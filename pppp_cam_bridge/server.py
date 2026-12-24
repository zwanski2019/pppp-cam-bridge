"""Threaded HTTP server providing live MJPEG video, G.711->WAV audio, SSE telemetry,
Prometheus metrics, NVR configs, recording/snapshot gallery, diagnostics, and REST control API.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .audio import build_streaming_wav_header
from .config import (
    validate_audio_codec,
    validate_positive_float,
    validate_video_param,
    validate_wifi_channel,
    validate_wifi_credentials,
)
from .diagnostics import (
    analyze_log_lines,
    build_runtime_diagnostics,
    format_prometheus_metrics,
    format_report_text,
)
from .errors import (
    AuthenticationError,
    BridgeError,
    PayloadTooLargeError,
    RequestValidationError,
    structured_error_from_exception,
)
from .pppp import PpppCameraClient
from .qr import render_qr_svg
from .recorder import MediaStore
from .wifi import get_host_lan_ip, get_iface_state

log = logging.getLogger("pppp_cam_bridge.server")

WEB_DIR = Path(__file__).parent / "web"
MAX_JSON_BODY_BYTES = 65536
MAX_DIAG_LOG_BODY_BYTES = 512 * 1024
FILE_STREAM_CHUNK_BYTES = 65536

_STATIC_ALLOWLIST: dict[str, str] = {
    "app.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "media-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self'"
)

_SAFE_HEADER_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")

# Per-IP rate limits (max_requests, window_seconds) for sensitive or expensive endpoints
_RATE_LIMITS: dict[str, tuple[int, float]] = {
    "/api/reboot": (3, 60.0),
    "/api/wifi/pair": (5, 60.0),
    "/api/wifi/scan": (8, 60.0),
    "/api/reconnect": (8, 60.0),
    "/api/diagnostics/analyze": (25, 60.0),
    "/api/auth/session": (10, 60.0),
}

_AUTH_EXEMPT_GET_PATHS: frozenset[str] = frozenset(
    {"/", "/index.html", "/healthz", "/static/app.css", "/static/app.js"}
)


def _sanitize_header_filename(filename: str) -> str:
    cleaned = _SAFE_HEADER_NAME_RE.sub("_", filename).strip("._")
    return cleaned or "download"


def _parse_byte_range(range_header: str, file_size: int) -> tuple[int, int] | None:
    """Parse a single HTTP ``Range: bytes=start-end`` header. Returns ``None`` if invalid."""
    m = _RANGE_RE.match(range_header.strip())
    if not m or file_size <= 0:
        return None
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        start = max(0, file_size - suffix)
        end = file_size - 1
        return start, end
    start = int(start_s)
    end = int(end_s) if end_s else file_size - 1
    if start >= file_size or end < start:
        return None
    end = min(end, file_size - 1)
    return start, end


class _SlidingWindowRateLimiter:
    """Thread-safe in-memory per-(client_ip, route) sliding window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], collections.deque[float]] = {}

    def check(self, client_ip: str, route: str, limit: int, window_s: float) -> tuple[bool, int]:
        now = time.monotonic()
        key = (client_ip, route)
        with self._lock:
            dq = self._hits.setdefault(key, collections.deque())
            cutoff = now - window_s
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_s - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


class CameraHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        client: PpppCameraClient,
        media: MediaStore | None = None,
        lan_exposed: bool = False,
        api_token: str | None = None,
    ) -> None:
        self.client = client
        self.media = media or MediaStore()
        self.lan_exposed = lan_exposed
        self.api_token = (api_token or "").strip() or None
        self._session_secret = secrets.token_bytes(32)
        self._rate_limiter = _SlidingWindowRateLimiter()
        self._iface_cache: tuple[float, dict[str, Any]] | None = None
        self.client.add_frame_listener(self.media.write_frame)
        super().__init__(server_address, CameraRequestHandler)

    def make_session_cookie_value(self) -> str:
        if not self.api_token:
            return ""
        return hmac.new(self._session_secret, self.api_token.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_api_token(self, candidate: str) -> bool:
        if not self.api_token:
            return True
        return hmac.compare_digest(candidate, self.api_token)

    def verify_session_cookie(self, cookie_val: str) -> bool:
        if not self.api_token or not cookie_val:
            return False
        expected = self.make_session_cookie_value()
        return hmac.compare_digest(cookie_val, expected)

    def get_cached_iface_state(self, iface: str) -> dict[str, Any]:
        now = time.monotonic()
        if self._iface_cache and (now - self._iface_cache[0]) < 3.0 and self._iface_cache[1].get("iface") == iface:
            return self._iface_cache[1]
        state = get_iface_state(iface)
        self._iface_cache = (now, state)
        return state

    def access_url(self) -> str:
        host_ip = get_host_lan_ip() if self.lan_exposed else self.server_address[0]
        return f"http://{host_ip}:{self.server_address[1]}/"

    def build_info_payload(self) -> dict[str, Any]:
        info = self.client.get_info()
        info["version"] = __version__
        if self.client.iface:
            info["wifi_bridge"] = self.get_cached_iface_state(self.client.iface)
        info["recording"] = self.media.recording_status()
        info["storage"] = self.media.storage_stats()
        info["snapshot_count"] = info["storage"]["snapshot_count"]
        info["recording_count"] = info["storage"]["recording_count"]
        port = self.server_address[1]
        info["server"] = {
            "host": self.server_address[0],
            "port": port,
            "lan_exposed": self.lan_exposed,
            "auth_required": bool(self.api_token),
            "access_url": self.access_url(),
        }
        return info

    def build_diagnostics_payload(self, *, redact_uids: bool = False) -> dict[str, Any]:
        rec_status = self.media.recording_status()
        storage = self.media.storage_stats()
        diag_fn = getattr(self.client, "get_diagnostics", None)
        if callable(diag_fn):
            try:
                return diag_fn(recording_status=rec_status, storage_stats=storage, redact_uids=redact_uids)
            except TypeError:
                return diag_fn(recording_status=rec_status)
        recent = getattr(self.client, "get_recent_errors", lambda: [])()
        return build_runtime_diagnostics(
            client_info=self.client.get_info(),
            recent_errors=recent,
            recording_status=rec_status,
            storage_stats=storage,
            redact_uids=redact_uids,
        )

    def server_close(self) -> None:
        try:
            self.media.stop_recording()
        except Exception:
            pass
        self.client.remove_frame_listener(self.media.write_frame)
        super().server_close()


class CameraRequestHandler(BaseHTTPRequestHandler):
    server: CameraHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("%s - %s", self.address_string(), format % args)

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Content-Security-Policy", _CSP_POLICY)

    def _send_json(
        self,
        obj: Any,
        status: int = HTTPStatus.OK,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_error(
        self,
        exc_or_msg: BaseException | str,
        status: int | None = None,
        *,
        code: str | None = None,
        category: str = "server",
        remediation: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if isinstance(exc_or_msg, BaseException):
            detail = structured_error_from_exception(exc_or_msg)
            http_status = status if status is not None else (
                exc_or_msg.http_status if isinstance(exc_or_msg, BridgeError) else HTTPStatus.BAD_GATEWAY
            )
        else:
            err = BridgeError(
                exc_or_msg,
                code=code or "SERVER_ERROR",
                category=category,
                remediation=remediation,
                http_status=int(status) if status is not None else HTTPStatus.BAD_REQUEST,
            )
            detail = err.to_dict()
            http_status = err.http_status
        self._send_json(
            {"ok": False, "error": detail["message"], "error_detail": detail},
            status=http_status,
            extra_headers=extra_headers,
        )

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        status: int = HTTPStatus.OK,
        filename: str | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if filename:
            safe_dl = _sanitize_header_filename(filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl}"')
        self.end_headers()
        self.wfile.write(data)

    def _check_csrf(self) -> bool:
        """Protect state-changing endpoints against cross-site browser requests."""
        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
            self._send_error(
                "Cross-site state-changing request blocked.",
                status=HTTPStatus.FORBIDDEN,
                code="CSRF_BLOCKED",
                category="security",
                remediation="Send control requests from the same origin as the PPPP Cam Bridge server.",
            )
            return False

        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            if origin.lower() == "null":
                self._send_error(
                    "Null-origin state-changing request blocked.",
                    status=HTTPStatus.FORBIDDEN,
                    code="CSRF_BLOCKED",
                    category="security",
                )
                return False
            parsed = urlparse(origin)
            origin_host = (parsed.hostname or "").lower()
            req_host_hdr = (self.headers.get("Host") or "").strip().lower()
            req_host = req_host_hdr.split(":", 1)[0] if req_host_hdr else ""
            loopback = {"127.0.0.1", "localhost", "::1"}
            same_host = bool(origin_host and req_host and origin_host == req_host)
            both_loopback = origin_host in loopback and req_host in loopback
            if not (same_host or both_loopback):
                self._send_error(
                    "Cross-origin state-changing request blocked.",
                    status=HTTPStatus.FORBIDDEN,
                    code="CSRF_BLOCKED",
                    category="security",
                    remediation="Ensure the browser Origin matches the bridge server Host header.",
                )
                return False
        return True

    def _is_authenticated(self) -> bool:
        if not self.server.api_token:
            return True
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            if self.server.verify_api_token(auth_hdr[7:].strip()):
                return True
        hdr_tok = (self.headers.get("X-API-Token") or "").strip()
        if hdr_tok and self.server.verify_api_token(hdr_tok):
            return True
        cookie_hdr = self.headers.get("Cookie")
        if cookie_hdr:
            jar = SimpleCookie()
            try:
                jar.load(cookie_hdr)
                morsel = jar.get("pppp_session")
                if morsel and self.server.verify_session_cookie(morsel.value):
                    return True
            except Exception:
                pass
        return False

    def _require_auth(self) -> bool:
        if self._is_authenticated():
            return True
        self._send_error(
            AuthenticationError(
                "API token required to access this endpoint.",
                code="AUTH_TOKEN_REQUIRED",
                remediation="Unlock the console with your API token or send 'Authorization: Bearer <token>'.",
                http_status=HTTPStatus.UNAUTHORIZED,
            ),
            status=HTTPStatus.UNAUTHORIZED,
            extra_headers={"WWW-Authenticate": 'Bearer realm="pppp-cam-bridge"'},
        )
        return False

    def _check_rate_limit(self, path: str) -> bool:
        rule = _RATE_LIMITS.get(path)
        if not rule:
            return True
        limit, window_s = rule
        client_ip = self.client_address[0] if self.client_address else "unknown"
        allowed, retry_after = self.server._rate_limiter.check(client_ip, path, limit, window_s)
        if not allowed:
            self._send_error(
                f"Rate limit exceeded for {path}; retry in {retry_after}s.",
                status=HTTPStatus.TOO_MANY_REQUESTS,
                code="RATE_LIMITED",
                category="server",
                remediation=f"Wait {retry_after} second(s) before repeating this operation.",
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    def _stream_file(
        self,
        fpath: Path,
        content_type: str,
        filename: str | None = None,
    ) -> None:
        """Stream a file in bounded chunks with HTTP Range support (206 Partial Content)."""
        file_size = fpath.stat().st_size
        range_hdr = self.headers.get("Range")
        start = 0
        end = file_size - 1
        status = HTTPStatus.OK

        if range_hdr:
            parsed_range = _parse_byte_range(range_hdr, file_size)
            if parsed_range is None:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self.send_header("Content-Range", f"bytes */{file_size}")
                self.send_header("Content-Length", "0")
                self._send_security_headers()
                self.end_headers()
                return
            start, end = parsed_range
            status = HTTPStatus.PARTIAL_CONTENT

        content_len = (end - start + 1) if file_size > 0 else 0
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(content_len))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if status == HTTPStatus.PARTIAL_CONTENT:
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
        if filename:
            safe_dl = _sanitize_header_filename(filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl}"')
        self.end_headers()

        if content_len == 0:
            return
        try:
            with fpath.open("rb") as fh:
                fh.seek(start)
                remaining = content_len
                while remaining > 0:
                    chunk = fh.read(min(FILE_STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _read_json_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise RequestValidationError("Invalid Content-Length header", code="REQ_INVALID_HEADER") from exc
        if length < 0:
            raise RequestValidationError("Negative Content-Length header", code="REQ_INVALID_HEADER")
        if length == 0:
            return {}
        if length > max_bytes:
            raise PayloadTooLargeError(
                f"Request body too large ({length} bytes; max {max_bytes} bytes)."
            )
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RequestValidationError(f"Invalid JSON: {exc}", code="REQ_INVALID_JSON") from exc
        if not isinstance(obj, dict):
            raise RequestValidationError("Request body must be a JSON object.", code="REQ_INVALID_JSON")
        return obj

    def _client_stopped(self) -> bool:
        fn = getattr(self.server.client, "is_stopped", None)
        return bool(fn()) if callable(fn) else False

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/healthz":
            info = self.server.client.get_info()
            strict = qs.get("strict") == ["1"]
            ready = bool(info.get("connected") and info.get("logged_in") and info.get("streaming"))
            status = HTTPStatus.SERVICE_UNAVAILABLE if (strict and not ready) else HTTPStatus.OK
            self._send_json(
                {
                    "ok": (not strict) or ready,
                    "status": "ok" if ready else "degraded",
                    "version": __version__,
                    "connected": bool(info.get("connected")),
                    "logged_in": bool(info.get("logged_in")),
                    "streaming": bool(info.get("streaming")),
                },
                status=status,
            )
            return

        if path in ("/", "/index.html"):
            html = (WEB_DIR / "index.html").read_bytes()
            self._send_bytes(html, "text/html; charset=utf-8")
            return

        if path.startswith("/static/"):
            asset = path[len("/static/") :]
            ctype = _STATIC_ALLOWLIST.get(asset)
            if not ctype:
                self._send_error("Static asset not found", status=HTTPStatus.NOT_FOUND, code="NOT_FOUND")
                return
            fpath = WEB_DIR / asset
            if not fpath.is_file():
                self._send_error("Static asset not found", status=HTTPStatus.NOT_FOUND, code="NOT_FOUND")
                return
            self._send_bytes(fpath.read_bytes(), ctype)
            return

        if path not in _AUTH_EXEMPT_GET_PATHS and not self._require_auth():
            return

        if path == "/api/info":
            self._send_json(self.server.build_info_payload())
            return

        if path == "/api/diagnostics":
            redact_uids = qs.get("redact_uids") == ["1"]
            diag = self.server.build_diagnostics_payload(redact_uids=redact_uids)
            self._send_json({"ok": True, **diag})
            return

        if path == "/api/diagnostics/bundle.json":
            redact_uids = qs.get("redact_uids") != ["0"]
            diag = self.server.build_diagnostics_payload(redact_uids=redact_uids)
            bundle = json.dumps({"ok": True, **diag}, indent=2, ensure_ascii=False).encode("utf-8")
            self._send_bytes(
                bundle,
                "application/json; charset=utf-8",
                filename="pppp-cam-bridge-diagnostics.json",
            )
            return

        if path == "/metrics":
            payload = format_prometheus_metrics(
                client_info=self.server.client.get_info(),
                recording_status=self.server.media.recording_status(),
                storage_stats=self.server.media.storage_stats(),
            ).encode("utf-8")
            self._send_bytes(payload, "text/plain; version=0.0.4; charset=utf-8")
            return

        if path == "/go2rtc.yml":
            base = self.server.access_url().rstrip("/")
            yml = (
                "# Auto-generated by PPPP Cam Bridge v" + __version__ + "\n"
                "streams:\n"
                "  pppp_camera:\n"
                f"    - ffmpeg:{base}/stream.mjpg#video=h264\n"
                f"    - ffmpeg:{base}/audio.wav#audio=opus\n"
            ).encode("utf-8")
            self._send_bytes(yml, "text/yaml; charset=utf-8")
            return

        if path == "/frigate.yml":
            base = self.server.access_url().rstrip("/")
            yml = (
                "# Auto-generated by PPPP Cam Bridge v" + __version__ + "\n"
                "go2rtc:\n"
                "  streams:\n"
                "    pppp_camera:\n"
                f"      - ffmpeg:{base}/stream.mjpg#video=h264\n"
                "cameras:\n"
                "  pppp_camera:\n"
                "    ffmpeg:\n"
                "      inputs:\n"
                "        - path: rtsp://127.0.0.1:8554/pppp_camera\n"
                "          roles:\n"
                "            - detect\n"
                "            - record\n"
                "    detect:\n"
                "      fps: 5\n"
            ).encode("utf-8")
            self._send_bytes(yml, "text/yaml; charset=utf-8")
            return

        if path == "/api/events":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store, no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self._send_security_headers()
            self.end_headers()
            wait_fn = getattr(self.server.client, "wait_for_state_change", None)
            seq = 0
            try:
                while not self._client_stopped():
                    snapshot = {
                        "info": self.server.build_info_payload(),
                        "diagnostics": self.server.build_diagnostics_payload(),
                    }
                    msg = f"event: state\ndata: {json.dumps(snapshot)}\n\n".encode("utf-8")
                    self.wfile.write(msg)
                    self.wfile.flush()
                    if callable(wait_fn):
                        seq = wait_fn(seq, timeout=1.5)
                    else:
                        time.sleep(1.5)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            return

        if path == "/api/qr.svg":
            target = (qs.get("target") or ["uid"])[0]
            raw_data = (qs.get("data") or [""])[0].strip()
            if not raw_data:
                if target == "url":
                    raw_data = self.server.access_url()
                elif self.server.client.camera:
                    raw_data = self.server.client.camera.uid_dashed
                else:
                    self._send_error(
                        "Camera UID not discovered yet",
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                        code="CAMERA_NOT_READY",
                    )
                    return
            try:
                svg = render_qr_svg(raw_data, module_size=7, border=4).encode("utf-8")
                self._send_bytes(svg, "image/svg+xml; charset=utf-8")
            except ValueError as exc:
                self._send_error(RequestValidationError(str(exc), code="QR_PAYLOAD_INVALID"))
            return

        if path == "/api/snapshots":
            self._send_json({"ok": True, "snapshots": self.server.media.list_snapshots()})
            return

        if path == "/api/recordings":
            self._send_json(
                {
                    "ok": True,
                    "status": self.server.media.recording_status(),
                    "storage": self.server.media.storage_stats(),
                    "recordings": self.server.media.list_recordings(),
                }
            )
            return

        if path.startswith("/captures/"):
            name = unquote(path[len("/captures/") :])
            try:
                fpath = self.server.media.get_snapshot_path(name)
                dl = fpath.name if qs.get("download") == ["1"] else None
                self._stream_file(fpath, "image/jpeg", filename=dl)
            except (ValueError, FileNotFoundError):
                self._send_error("Snapshot not found", status=HTTPStatus.NOT_FOUND, code="MEDIA_NOT_FOUND")
            return

        if path.startswith("/recordings/"):
            name = unquote(path[len("/recordings/") :])
            try:
                fpath = self.server.media.get_recording_path(name)
                ctype = "video/mp4" if fpath.suffix == ".mp4" else "application/octet-stream"
                dl = fpath.name if qs.get("download") == ["1"] else None
                self._stream_file(fpath, ctype, filename=dl)
            except (ValueError, FileNotFoundError):
                self._send_error("Recording not found", status=HTTPStatus.NOT_FOUND, code="MEDIA_NOT_FOUND")
            return

        if path == "/api/wifi/scan":
            if not self._check_rate_limit(path):
                return
            try:
                networks = self.server.client.scan_wifi(timeout=6.0)
                self._send_json({"ok": True, "networks": networks})
            except Exception as exc:
                self._send_error(exc, status=HTTPStatus.BAD_GATEWAY)
            return

        if path == "/snapshot.jpg":
            frame = self.server.client.get_latest_frame()
            if not frame:
                _, frame = self.server.client.wait_for_frame(0, timeout=3.0)
            if not frame:
                self._send_error(
                    "No video frame available yet",
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                    code="VIDEO_UNAVAILABLE",
                )
                return
            if qs.get("save") == ["1"]:
                prefix = self.server.client.camera.uid_compact if self.server.client.camera else "camera"
                self.server.media.save_snapshot(frame, prefix=prefix)
            dl_name = None
            if qs.get("download") == ["1"]:
                cam_id = self.server.client.camera.uid_dashed if self.server.client.camera else "camera"
                dl_name = f"{cam_id}-snapshot.jpg"
            self._send_bytes(frame, "image/jpeg", filename=dl_name)
            return

        if path == "/stream.mjpg":
            boundary = "ppppframe"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"multipart/x-mixed-replace; boundary={boundary}")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self._send_security_headers()
            self.end_headers()
            acq = getattr(self.server.client, "acquire_stream", None)
            rel = getattr(self.server.client, "release_stream", None)
            if callable(acq):
                acq()
            seq = 0
            try:
                while not self._client_stopped():
                    new_seq, frame = self.server.client.wait_for_frame(seq, timeout=4.0)
                    if self._client_stopped():
                        break
                    if not frame or new_seq == seq:
                        continue
                    seq = new_seq
                    header = (
                        f"--{boundary}\r\n"
                        f"Content-Type: image/jpeg\r\n"
                        f"Content-Length: {len(frame)}\r\n\r\n"
                    ).encode("ascii")
                    self.wfile.write(header)
                    self.wfile.write(frame)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                if callable(rel):
                    rel()
            return

        if path == "/audio.wav":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Cache-Control", "no-store, no-cache")
            self._send_security_headers()
            self.end_headers()
            self.server.client.acquire_audio()
            seq = 0
            try:
                self.wfile.write(build_streaming_wav_header(sample_rate=8000, channels=1, bits_per_sample=16))
                self.wfile.flush()
                while not self._client_stopped():
                    seq, chunks = self.server.client.wait_for_audio(seq, timeout=2.0)
                    if self._client_stopped():
                        break
                    if not chunks:
                        # Write 100ms of silence keepalive so browser audio buffers don't stall
                        self.wfile.write(b"\x00" * 1600)
                        self.wfile.flush()
                        continue
                    for chunk in chunks:
                        self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                self.server.client.release_audio()
            return

        self._send_error("Not found", status=HTTPStatus.NOT_FOUND, code="NOT_FOUND")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_csrf():
            return
        if not self._check_rate_limit(path):
            return

        if path == "/api/auth/session":
            try:
                body = self._read_json_body()
            except BridgeError as exc:
                self._send_error(exc)
                return
            token = str(body.get("token", ""))
            if not self.server.verify_api_token(token):
                self._send_error(
                    AuthenticationError("Invalid API token.", code="AUTH_TOKEN_INVALID"),
                    status=HTTPStatus.UNAUTHORIZED,
                )
                return
            cookie_val = self.server.make_session_cookie_value()
            headers = (
                {"Set-Cookie": f"pppp_session={cookie_val}; HttpOnly; SameSite=Lax; Path=/"}
                if cookie_val
                else None
            )
            self._send_json({"ok": True, "authenticated": True}, extra_headers=headers)
            return

        if not self._require_auth():
            return

        max_bytes = MAX_DIAG_LOG_BODY_BYTES if path == "/api/diagnostics/analyze" else MAX_JSON_BODY_BYTES
        try:
            body = self._read_json_body(max_bytes=max_bytes)
        except BridgeError as exc:
            self._send_error(exc)
            return

        client = self.server.client
        try:
            if path == "/api/diagnostics/analyze":
                log_text = body.get("log_text", "")
                if not isinstance(log_text, str):
                    raise RequestValidationError(
                        "Field 'log_text' must be a string.",
                        code="REQ_INVALID_LOG_TEXT",
                    )
                redact_uids = bool(body.get("redact_uids", False))
                raw_source = body.get("source", "<uploaded>")
                source_name = str(raw_source).strip()[:80] if isinstance(raw_source, str) and raw_source.strip() else "<uploaded>"
                report = analyze_log_lines(
                    log_text.splitlines(),
                    source=source_name,
                    redact_uids=redact_uids,
                )
                self._send_json(
                    {
                        "ok": True,
                        "report": report.to_dict(),
                        "text_report": format_report_text(report),
                    }
                )
                return

            if path == "/api/reconnect":
                reconn = getattr(client, "reconnect", None)
                if callable(reconn):
                    reconn()
                self._send_json({"ok": True, "reconnecting": True})
                return

            if path == "/api/ptz":
                direction = str(body.get("direction", "stop"))
                mode = str(body.get("mode", "step")).strip().lower()
                if mode not in ("start", "stop", "step"):
                    raise RequestValidationError(
                        f"Invalid PTZ mode: {mode!r} (expected 'start', 'stop', or 'step').",
                        code="REQ_INVALID_PTZ_MODE",
                    )
                if mode == "start":
                    client.ptz_move(direction)
                elif mode == "stop":
                    client.ptz_stop()
                else:
                    duration = validate_positive_float(
                        body.get("duration", 0.3), "duration", min_value=0.05, max_value=2.0
                    )
                    client.ptz_step(direction, duration=duration)
                self._send_json({"ok": True, "direction": direction, "mode": mode})
                return

            if path == "/api/ptz/preset":
                action = str(body.get("action", "goto")).strip().lower()
                slot_raw = body.get("slot")
                if isinstance(slot_raw, bool) or slot_raw is None:
                    raise RequestValidationError("PTZ preset 'slot' must be an integer 1..8.", code="REQ_INVALID_PTZ_PRESET")
                try:
                    slot = int(slot_raw)
                except (TypeError, ValueError) as exc:
                    raise RequestValidationError("PTZ preset 'slot' must be an integer 1..8.", code="REQ_INVALID_PTZ_PRESET") from exc
                client.ptz_preset(action, slot)
                self._send_json({"ok": True, "action": action, "slot": slot})
                return

            if path == "/api/video":
                updated: dict[str, Any] = {}
                for field in (
                    "resolution",
                    "rotate",
                    "brightness",
                    "contrast",
                    "saturation",
                    "sharpness",
                    "framerate",
                    "bitrate",
                    "osd",
                    "ircut",
                    "movedetection",
                ):
                    if field in body:
                        validated = validate_video_param(field, body[field])
                        client.set_video_param(field, validated)
                        updated[field] = validated
                self._send_json({"ok": True, "updated": updated, "resolution": client.resolution})
                return

            if path == "/api/audio/codec":
                codec = validate_audio_codec(str(body.get("codec", "alaw")))
                client.audio_codec = codec
                self._send_json({"ok": True, "codec": codec})
                return

            if path == "/api/motion":
                if "threshold" in body:
                    thr = validate_positive_float(body["threshold"], "threshold", min_value=1.0, max_value=100.0)
                    client.motion_threshold = thr
                self._send_json({"ok": True, "threshold": client.motion_threshold})
                return

            if path == "/api/snapshots":
                frame = client.get_latest_frame()
                if not frame:
                    self._send_error(
                        "No video frame available yet",
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                        code="VIDEO_UNAVAILABLE",
                    )
                    return
                prefix = client.camera.uid_compact if client.camera else "camera"
                saved = self.server.media.save_snapshot(frame, prefix=prefix)
                self._send_json({"ok": True, "snapshot": saved})
                return

            if path == "/api/record/start":
                prefix = client.camera.uid_compact if client.camera else "camera"
                fps = getattr(client, "fps", 6.0)
                fps = fps if fps >= 1.0 else 6.0
                st = self.server.media.start_recording(prefix=prefix, fps=fps)
                self._send_json({"ok": True, **st})
                return

            if path == "/api/record/stop":
                res = self.server.media.stop_recording()
                self._send_json({"ok": True, **res})
                return

            if path == "/api/light":
                client.toggle_white_light()
                self._send_json({"ok": True})
                return

            if path == "/api/ir":
                client.toggle_ir()
                self._send_json({"ok": True})
                return

            if path == "/api/sync-clock":
                res = client.sync_clock()
                self._send_json({"ok": True, **res})
                return

            if path == "/api/wifi/pair":
                ssid, password = validate_wifi_credentials(
                    str(body.get("ssid", "")),
                    str(body.get("password", "")),
                )
                channel = validate_wifi_channel(body.get("channel", 0) or 0)
                acked = client.provision_wifi(ssid=ssid, password=password, channel=channel)
                self._send_json({"ok": True, "acked": acked, "ssid": ssid, "channel": channel})
                return

            if path == "/api/reboot":
                client.reboot()
                self._send_json({"ok": True})
                return

            self._send_error("Not found", status=HTTPStatus.NOT_FOUND, code="NOT_FOUND")
        except BridgeError as exc:
            self._send_error(exc)
        except ValueError as exc:
            self._send_error(RequestValidationError(str(exc)), status=HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_error(exc, status=HTTPStatus.BAD_GATEWAY)

    def do_DELETE(self) -> None:
        if not self._check_csrf():
            return
        if not self._require_auth():
            return

        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path.startswith("/api/snapshots/"):
                name = unquote(path[len("/api/snapshots/") :])
                self.server.media.delete_snapshot(name)
                self._send_json({"ok": True, "deleted": name})
                return
            if path.startswith("/api/recordings/"):
                name = unquote(path[len("/api/recordings/") :])
                self.server.media.delete_recording(name)
                self._send_json({"ok": True, "deleted": name})
                return
            self._send_error("Not found", status=HTTPStatus.NOT_FOUND, code="NOT_FOUND")
        except (ValueError, FileNotFoundError) as exc:
            self._send_error(str(exc), status=HTTPStatus.NOT_FOUND, code="MEDIA_NOT_FOUND")
        except BridgeError as exc:
            self._send_error(exc)
        except RuntimeError as exc:
            self._send_error(str(exc), status=HTTPStatus.CONFLICT, code="MEDIA_ACTIVE_RECORDING")


def run_server(
    client: PpppCameraClient,
    host: str = "127.0.0.1",
    port: int = 4000,
    media_dir: str | Path = "./media",
    lan_exposed: bool = False,
    *,
    api_token: str | None = None,
    max_snapshots: int | None = None,
    max_recordings: int | None = None,
) -> CameraHTTPServer:
    media = MediaStore(
        base_dir=media_dir,
        max_snapshots=max_snapshots,
        max_recordings=max_recordings,
    )
    return CameraHTTPServer(
        (host, port),
        client,
        media=media,
        lan_exposed=lan_exposed,
        api_token=api_token,
    )
