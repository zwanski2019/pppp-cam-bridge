"""Threaded HTTP server providing live MJPEG video, G.711->WAV audio, recording,
snapshot gallery, QR codes, Home Assistant metadata, and REST control API.
"""

from __future__ import annotations

import json
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .audio import build_streaming_wav_header
from .pppp import PpppCameraClient
from .qr import render_qr_svg
from .recorder import MediaStore
from .wifi import get_host_lan_ip, get_iface_state

log = logging.getLogger("pppp_cam_bridge.server")

WEB_DIR = Path(__file__).parent / "web"


class CameraHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        client: PpppCameraClient,
        media: MediaStore | None = None,
        lan_exposed: bool = False,
    ) -> None:
        self.client = client
        self.media = media or MediaStore()
        self.lan_exposed = lan_exposed
        self.client.add_frame_listener(self.media.write_frame)
        super().__init__(server_address, CameraRequestHandler)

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

    def _send_json(self, obj: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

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
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 65536))
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            html = (WEB_DIR / "index.html").read_bytes()
            self._send_bytes(html, "text/html; charset=utf-8")
            return

        if path == "/api/info":
            info = self.server.client.get_info()
            if self.server.client.iface:
                info["wifi_bridge"] = get_iface_state(self.server.client.iface)
            info["recording"] = self.server.media.recording_status()
            info["snapshot_count"] = len(self.server.media.list_snapshots())
            info["recording_count"] = len(self.server.media.list_recordings())
            host_ip = get_host_lan_ip() if self.server.lan_exposed else self.server.server_address[0]
            port = self.server.server_address[1]
            info["server"] = {
                "host": self.server.server_address[0],
                "port": port,
                "lan_exposed": self.server.lan_exposed,
                "access_url": f"http://{host_ip}:{port}/",
            }
            self._send_json(info)
            return

        if path == "/api/qr.svg":
            target = (qs.get("target") or ["uid"])[0]
            raw_data = (qs.get("data") or [""])[0].strip()
            if not raw_data:
                if target == "url":
                    host_ip = get_host_lan_ip() if self.server.lan_exposed else self.server.server_address[0]
                    raw_data = f"http://{host_ip}:{self.server.server_address[1]}/"
                elif self.server.client.camera:
                    raw_data = self.server.client.camera.uid_dashed
                else:
                    self._send_json({"ok": False, "error": "Camera UID not discovered yet"}, status=HTTPStatus.SERVICE_UNAVAILABLE)
                    return
            try:
                svg = render_qr_svg(raw_data, module_size=7, border=4).encode("utf-8")
                self._send_bytes(svg, "image/svg+xml; charset=utf-8")
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/snapshots":
            self._send_json({"ok": True, "snapshots": self.server.media.list_snapshots()})
            return

        if path == "/api/recordings":
            self._send_json(
                {
                    "ok": True,
                    "status": self.server.media.recording_status(),
                    "recordings": self.server.media.list_recordings(),
                }
            )
            return

        if path.startswith("/captures/"):
            name = unquote(path[len("/captures/") :])
            try:
                fpath = self.server.media.get_snapshot_path(name)
                dl = fpath.name if qs.get("download") == ["1"] else None
                self._send_bytes(fpath.read_bytes(), "image/jpeg", filename=dl)
            except (ValueError, FileNotFoundError):
                self._send_json({"ok": False, "error": "Snapshot not found"}, status=HTTPStatus.NOT_FOUND)
            return

        if path.startswith("/recordings/"):
            name = unquote(path[len("/recordings/") :])
            try:
                fpath = self.server.media.get_recording_path(name)
                ctype = "video/mp4" if fpath.suffix == ".mp4" else "application/octet-stream"
                dl = fpath.name if qs.get("download") == ["1"] else None
                self._send_bytes(fpath.read_bytes(), ctype, filename=dl)
            except (ValueError, FileNotFoundError):
                self._send_json({"ok": False, "error": "Recording not found"}, status=HTTPStatus.NOT_FOUND)
            return

        if path == "/api/wifi/scan":
            try:
                networks = self.server.client.scan_wifi(timeout=6.0)
                self._send_json({"ok": True, "networks": networks})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_GATEWAY)
            return

        if path == "/snapshot.jpg":
            frame = self.server.client.get_latest_frame()
            if not frame:
                _, frame = self.server.client.wait_for_frame(0, timeout=3.0)
            if not frame:
                self._send_json({"ok": False, "error": "No video frame available yet"}, status=HTTPStatus.SERVICE_UNAVAILABLE)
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
            self.end_headers()
            seq = 0
            try:
                while True:
                    seq, frame = self.server.client.wait_for_frame(seq, timeout=4.0)
                    if not frame:
                        continue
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

        if path == "/audio.wav":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Cache-Control", "no-store, no-cache")
            self.end_headers()
            self.server.client.acquire_audio()
            seq = 0
            try:
                self.wfile.write(build_streaming_wav_header(sample_rate=8000, channels=1, bits_per_sample=16))
                self.wfile.flush()
                while True:
                    seq, chunks = self.server.client.wait_for_audio(seq, timeout=2.0)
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

        self._send_json({"ok": False, "error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"ok": False, "error": f"Invalid JSON: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        client = self.server.client
        try:
            if path == "/api/ptz":
                direction = str(body.get("direction", "stop"))
                mode = str(body.get("mode", "step"))
                if mode == "start":
                    client.ptz_move(direction)
                elif mode == "stop":
                    client.ptz_stop()
                else:
                    duration = float(body.get("duration", 0.3))
                    client.ptz_step(direction, duration=duration)
                self._send_json({"ok": True, "direction": direction, "mode": mode})
                return

            if path == "/api/video":
                updated: dict[str, Any] = {}
                for field in ("resolution", "rotate", "brightness", "contrast", "saturation", "sharpness", "framerate", "bitrate"):
                    if field in body:
                        client.set_video_param(field, body[field])
                        updated[field] = body[field]
                self._send_json({"ok": True, "updated": updated, "resolution": client.resolution})
                return

            if path == "/api/audio/codec":
                codec = str(body.get("codec", "alaw")).lower()
                if codec not in ("alaw", "ulaw"):
                    raise ValueError("Codec must be 'alaw' or 'ulaw'")
                client.audio_codec = codec
                self._send_json({"ok": True, "codec": codec})
                return

            if path == "/api/motion":
                if "threshold" in body:
                    thr = max(1.0, min(float(body["threshold"]), 100.0))
                    client.motion_threshold = thr
                self._send_json({"ok": True, "threshold": client.motion_threshold})
                return

            if path == "/api/snapshots":
                frame = client.get_latest_frame()
                if not frame:
                    self._send_json({"ok": False, "error": "No video frame available yet"}, status=HTTPStatus.SERVICE_UNAVAILABLE)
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
                ssid = str(body.get("ssid", "")).strip()
                password = str(body.get("password", ""))
                channel = int(body.get("channel", 0) or 0)
                acked = client.provision_wifi(ssid=ssid, password=password, channel=channel)
                self._send_json({"ok": True, "acked": acked, "ssid": ssid, "channel": channel})
                return

            if path == "/api/reboot":
                client.reboot()
                self._send_json({"ok": True})
                return

            self._send_json({"ok": False, "error": "Not found"}, status=HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_GATEWAY)

    def do_DELETE(self) -> None:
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
            self._send_json({"ok": False, "error": "Not found"}, status=HTTPStatus.NOT_FOUND)
        except (ValueError, FileNotFoundError) as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.NOT_FOUND)
        except RuntimeError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.CONFLICT)


def run_server(
    client: PpppCameraClient,
    host: str = "127.0.0.1",
    port: int = 4000,
    media_dir: str | Path = "./media",
    lan_exposed: bool = False,
) -> CameraHTTPServer:
    media = MediaStore(base_dir=media_dir)
    return CameraHTTPServer((host, port), client, media=media, lan_exposed=lan_exposed)
