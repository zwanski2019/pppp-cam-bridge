"""End-to-end HTTP server, MediaStore, streaming, diagnostics, and REST API tests."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from pppp_cam_bridge import __version__
from pppp_cam_bridge.pppp import DiscoveredCamera, encode_uid_bytes
from pppp_cam_bridge.recorder import MediaStore
from pppp_cam_bridge.server import WEB_DIR, CameraHTTPServer

# Minimal valid JPEG bytes (SOI + APP0 + EOI) for HTTP/storage testing
FAKE_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + (b"\x00" * 64) + b"\xff\xd9"


class MockCameraClient:
    def __init__(self) -> None:
        self.iface = ""
        self.fps = 6.0
        self.resolution = "hd"
        self.audio_codec = "alaw"
        self.motion_threshold = 18.0
        self._stopped = threading.Event()
        self.audio_acquired = 0
        self.audio_released = 0
        self.camera = DiscoveredCamera(
            ip="192.168.1.55",
            port=51234,
            uid_dashed="PTZA-123456-ABCDE",
            uid_compact="PTZA123456ABCDE",
            prefix="PTZA",
            serial=123456,
            suffix="ABCDE",
            uid_bytes=encode_uid_bytes("PTZA", 123456, "ABCDE"),
        )
        self.actions: list[tuple[str, Any]] = []
        self._listeners: list[Any] = []

    def is_stopped(self) -> bool:
        return self._stopped.is_set()

    def stop(self) -> None:
        self._stopped.set()

    def add_frame_listener(self, fn: Any) -> None:
        self._listeners.append(fn)

    def remove_frame_listener(self, fn: Any) -> None:
        if fn in self._listeners:
            self._listeners.remove(fn)

    def push_test_frame(self) -> None:
        for fn in self._listeners:
            fn(FAKE_JPEG)

    def get_info(self) -> dict[str, Any]:
        return {
            "connected": True,
            "logged_in": True,
            "streaming": True,
            "audio_streaming": False,
            "audio_codec": self.audio_codec,
            "protocol": "binary",
            "fps": 6.0,
            "last_frame_bytes": len(FAKE_JPEG),
            "total_frames": 42,
            "total_audio_bytes": 0,
            "resolution": self.resolution,
            "motion_score": 5.0,
            "motion_threshold": self.motion_threshold,
            "motion_events": [],
            "last_error": None,
            "camera": self.camera.to_dict(),
            "status": {"firmware": "2.2.15.93"},
            "iface": self.iface,
        }

    def get_latest_frame(self) -> bytes:
        return FAKE_JPEG

    def wait_for_frame(self, last_seq: int = 0, timeout: float = 1.0) -> tuple[int, bytes]:
        if self._stopped.is_set():
            return last_seq, FAKE_JPEG
        return last_seq + 1, FAKE_JPEG

    def acquire_audio(self) -> None:
        self.audio_acquired += 1

    def release_audio(self) -> None:
        self.audio_released += 1

    def wait_for_audio(self, last_seq: int = 0, timeout: float = 1.0) -> tuple[int, list[bytes]]:
        if self._stopped.is_set():
            return last_seq, []
        self._stopped.set()
        return last_seq + 1, [b"\x01\x02" * 8]

    def ptz_move(self, direction: str) -> None:
        self.actions.append(("ptz_move", direction))

    def ptz_preset(self, action: str, slot: int) -> None:
        if not (1 <= slot <= 8):
            raise ValueError("Invalid preset slot")
        self.actions.append(("ptz_preset", (action, slot)))

    def reconnect(self) -> None:
        self.actions.append(("reconnect", None))

    def ptz_stop(self) -> None:
        self.actions.append(("ptz_stop", None))

    def ptz_step(self, direction: str, duration: float = 0.3) -> None:
        self.actions.append(("ptz_step", direction))

    def set_video_param(self, name: str, value: Any) -> None:
        if name == "resolution":
            self.resolution = str(value)
        self.actions.append(("video_param", (name, value)))

    def toggle_white_light(self) -> None:
        self.actions.append(("light", None))

    def toggle_ir(self) -> None:
        self.actions.append(("ir", None))

    def sync_clock(self) -> dict[str, Any]:
        self.actions.append(("sync_clock", None))
        return {"timestamp": 1700000000, "tz_west_seconds": 0, "supported": True, "synced": True}

    def scan_wifi(self, timeout: float = 5.0) -> list[dict[str, Any]]:
        return [{"ssid": "HomeWiFi_24G", "bssid": "00:11:22:33:44:55", "rssi": -50, "channel": 6}]

    def provision_wifi(self, ssid: str, password: str, channel: int = 0) -> bool:
        self.actions.append(("pair", (ssid, channel)))
        return True

    def reboot(self) -> None:
        self.actions.append(("reboot", None))


class ServerApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = MediaStore(base_dir=Path(self.tmp.name))
        self.media.ffmpeg_path = None  # Force deterministic pure-Python .mjpeg recording in unit tests
        self.client = MockCameraClient()
        self.srv = CameraHTTPServer(("127.0.0.1", 0), self.client, media=self.media)  # type: ignore[arg-type]
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.client.stop()
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, Any, bytes]:
        req = urllib.request.Request(f"{self.base}{path}", headers=headers or {})
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status, resp.headers, resp.read()

    def _post_raw(self, path: str, raw: bytes) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=raw,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = json.loads(exc.read().decode("utf-8"))
            exc.close()
            return exc.code, body

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        status, body = self._post_raw(path, json.dumps(payload).encode("utf-8"))
        self.assertEqual(status, 200)
        return body

    def test_ui_and_info_and_qr_and_diagnostics(self) -> None:
        st, hdrs, body = self._get("/")
        self.assertEqual(st, 200)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn(b"PPPP Cam Bridge", body)

        st, _hdrs, body = self._get("/api/info")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["camera"]["uid_dashed"], "PTZA-123456-ABCDE")
        self.assertEqual(data["camera"]["family"]["primary_app"], "YsxLite")

        st, _hdrs, diag_body = self._get("/api/diagnostics")
        self.assertEqual(st, 200)
        diag = json.loads(diag_body)
        self.assertTrue(diag["ok"])
        self.assertEqual(diag["health_status"], "healthy")
        self.assertEqual(diag["session"]["camera_uid"], "PTZA-123456-ABCDE")

        st, hdrs, svg = self._get("/api/qr.svg?target=uid")
        self.assertEqual(st, 200)
        self.assertIn("image/svg+xml", hdrs.get("Content-Type", ""))
        self.assertTrue(svg.startswith(b"<svg "))

    def test_snapshot_gallery_and_path_traversal_guard(self) -> None:
        res = self._post("/api/snapshots", {})
        self.assertTrue(res["ok"])
        name = res["snapshot"]["name"]

        st, hdrs, jpg = self._get(f"/captures/{name}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Content-Type"), "image/jpeg")
        self.assertEqual(jpg, FAKE_JPEG)

        # Path traversal attempt must return 404
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/captures/..%2F..%2Fetc%2Fpasswd")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

        req = urllib.request.Request(f"{self.base}/api/snapshots/{name}", method="DELETE")
        with urllib.request.urlopen(req, timeout=3) as resp:
            self.assertEqual(resp.status, 200)

    def test_recording_lifecycle_range_streaming_and_controls(self) -> None:
        st_rec = self._post("/api/record/start", {})
        self.assertTrue(st_rec["recording"])
        self.client.push_test_frame()
        self.client.push_test_frame()

        # Deleting active recording must return 409 Conflict
        req_del = urllib.request.Request(f"{self.base}/api/recordings/{st_rec['filename']}", method="DELETE")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_del, timeout=3)
        self.assertEqual(ctx.exception.code, 409)
        ctx.exception.close()

        stop_rec = self._post("/api/record/stop", {})
        self.assertFalse(stop_rec["recording"])
        self.assertIsNotNone(stop_rec["saved"])
        rec_name = stop_rec["saved"]["name"]

        st, hdrs, data = self._get(f"/recordings/{rec_name}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Accept-Ranges"), "bytes")
        self.assertEqual(data, FAKE_JPEG * 2)

        # HTTP Range partial content (206) and out-of-bounds range (416)
        st_part, hdrs_part, part = self._get(f"/recordings/{rec_name}", headers={"Range": "bytes=0-15"})
        self.assertEqual(st_part, 206)
        self.assertEqual(part, (FAKE_JPEG * 2)[:16])
        self.assertEqual(hdrs_part.get("Content-Range"), f"bytes 0-15/{len(FAKE_JPEG) * 2}")

        with self.assertRaises(urllib.error.HTTPError) as ctx_416:
            self._get(f"/recordings/{rec_name}", headers={"Range": "bytes=999999-1000000"})
        self.assertEqual(ctx_416.exception.code, 416)
        ctx_416.exception.close()

        self.assertTrue(self._post("/api/ptz", {"direction": "left_right", "mode": "start"})["ok"])
        self.assertTrue(self._post("/api/video", {"brightness": 140, "contrast": 120})["ok"])
        self.assertTrue(self._post("/api/audio/codec", {"codec": "ulaw"})["ok"])
        self.assertEqual(self.client.audio_codec, "ulaw")
        self.assertTrue(self._post("/api/motion", {"threshold": 25})["ok"])
        self.assertEqual(self.client.motion_threshold, 25.0)

    def test_validation_errors_and_structured_payloads(self) -> None:
        # Non-object JSON body -> 400
        code, body = self._post_raw("/api/ptz", b"[]")
        self.assertEqual(code, 400)
        self.assertFalse(body["ok"])
        self.assertEqual(body["error_detail"]["code"], "REQ_INVALID_JSON")

        # Oversized body -> 413
        code, body = self._post_raw("/api/ptz", b"{" + b" " * 70000 + b"}")
        self.assertEqual(code, 413)
        self.assertEqual(body["error_detail"]["code"], "REQ_PAYLOAD_TOO_LARGE")

        # Out-of-range video param -> 400 (not 502 struct.error)
        code, body = self._post_raw("/api/video", json.dumps({"brightness": -10}).encode("utf-8"))
        self.assertEqual(code, 400)
        self.assertEqual(body["error_detail"]["code"], "CFG_INVALID_VIDEO_PARAM")

        # Invalid PTZ mode -> 400
        code, body = self._post_raw("/api/ptz", json.dumps({"direction": "up", "mode": "turbo"}).encode("utf-8"))
        self.assertEqual(code, 400)
        self.assertEqual(body["error_detail"]["code"], "REQ_INVALID_PTZ_MODE")

        # Invalid Wi-Fi channel -> 400
        code, body = self._post_raw(
            "/api/wifi/pair", json.dumps({"ssid": "Home", "password": "pw", "channel": 99}).encode("utf-8")
        )
        self.assertEqual(code, 400)
        self.assertEqual(body["error_detail"]["code"], "CFG_INVALID_CHANNEL")

    def test_audio_and_mjpeg_streams_exit_cleanly_on_client_stop(self) -> None:
        # Audio endpoint serves WAV header + 1 chunk and exits cleanly once client stops
        st, hdrs, wav = self._get("/audio.wav")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Content-Type"), "audio/wav")
        self.assertTrue(wav.startswith(b"RIFF"))
        self.assertEqual(self.client.audio_acquired, 1)
        self.assertEqual(self.client.audio_released, 1)

        # MJPEG endpoint exits immediately when client is stopped without spinning
        st2, hdrs2, mjpg = self._get("/stream.mjpg")
        self.assertEqual(st2, 200)
        self.assertIn("multipart/x-mixed-replace", hdrs2.get("Content-Type", ""))
        self.assertEqual(mjpg, b"")

    def test_web_ui_has_diagnostics_tab_and_no_unsafe_innerhtml(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "app.css").read_text(encoding="utf-8")
        self.assertNotIn(".innerHTML", html)
        self.assertNotIn(".innerHTML", js)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<style>", html)
        self.assertNotIn(".style.", js)
        self.assertIn('id="tab-diag"', html)
        self.assertIn("/api/diagnostics/analyze", js)
        self.assertIn("--signal:", css)

    def test_static_assets_csp_healthz_metrics_nvr_and_bundle(self) -> None:
        st, hdrs, html = self._get("/")
        self.assertEqual(st, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)

        st_css, h_css, css_bytes = self._get("/static/app.css")
        self.assertEqual(st_css, 200)
        self.assertIn("text/css", h_css.get("Content-Type", ""))
        self.assertIn(b"--canvas", css_bytes)

        st_js, h_js, js_bytes = self._get("/static/app.js")
        self.assertEqual(st_js, 200)
        self.assertIn("application/javascript", h_js.get("Content-Type", ""))
        self.assertIn(b"/api/events", js_bytes)

        with self.assertRaises(urllib.error.HTTPError) as ctx_trav:
            self._get("/static/../server.py")
        self.assertEqual(ctx_trav.exception.code, 404)
        ctx_trav.exception.close()

        st_hz, _, hz_raw = self._get("/healthz?strict=1")
        self.assertEqual(st_hz, 200)
        self.assertEqual(json.loads(hz_raw)["status"], "ok")

        st_m, h_m, prom = self._get("/metrics")
        self.assertEqual(st_m, 200)
        self.assertIn("text/plain", h_m.get("Content-Type", ""))
        self.assertIn(b"pppp_cam_frames_total 42", prom)

        st_g, _, go2rtc = self._get("/go2rtc.yml")
        self.assertEqual(st_g, 200)
        self.assertIn(b"/stream.mjpg", go2rtc)

        st_f, _, frigate = self._get("/frigate.yml")
        self.assertEqual(st_f, 200)
        self.assertIn(b"pppp_camera:", frigate)

        st_b, h_b, bundle_raw = self._get("/api/diagnostics/bundle.json")
        self.assertEqual(st_b, 200)
        self.assertIn("attachment", h_b.get("Content-Disposition", ""))
        bundle = json.loads(bundle_raw)
        self.assertEqual(bundle["session"]["camera_uid"], "PTZA-******-*****")

        # Reconnect & PTZ presets
        self.assertTrue(self._post("/api/reconnect", {})["reconnecting"])
        self.assertTrue(self._post("/api/ptz/preset", {"action": "save", "slot": 2})["ok"])
        code_bad_slot, _ = self._post_raw("/api/ptz/preset", json.dumps({"action": "goto", "slot": 99}).encode("utf-8"))
        self.assertEqual(code_bad_slot, 400)

        # SSE /api/events emits 'event: state' and terminates cleanly when client stops
        self.client.wait_for_state_change = lambda seq, timeout=1.0: (self.client.stop() or seq + 1)  # type: ignore[attr-defined]
        st_sse, h_sse, sse_raw = self._get("/api/events")
        self.assertEqual(st_sse, 200)
        self.assertIn("text/event-stream", h_sse.get("Content-Type", ""))
        self.assertIn(b"event: state", sse_raw)
        self.assertIn(b'"diagnostics":', sse_raw)

    def test_csrf_and_rate_limiting(self) -> None:
        # Cross-site Sec-Fetch-Site must be blocked with 403 CSRF_BLOCKED
        req = urllib.request.Request(
            f"{self.base}/api/light",
            data=b"{}",
            headers={"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=3)
        self.assertEqual(ctx.exception.code, 403)
        self.assertEqual(json.loads(ctx.exception.read())["error_detail"]["code"], "CSRF_BLOCKED")
        ctx.exception.close()

        # Cross-origin Origin header must be blocked with 403 CSRF_BLOCKED
        req2 = urllib.request.Request(
            f"{self.base}/api/light",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req2, timeout=3)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

        # Rate limiting on /api/reboot (limit 3/60s -> 4th returns 429)
        for _ in range(3):
            self.assertTrue(self._post("/api/reboot", {})["ok"])
        code_429, body_429 = self._post_raw("/api/reboot", b"{}")
        self.assertEqual(code_429, 429)
        self.assertEqual(body_429["error_detail"]["code"], "RATE_LIMITED")

    def test_optional_api_token_auth_bearer_and_cookie(self) -> None:
        auth_srv = CameraHTTPServer(
            ("127.0.0.1", 0),
            self.client,  # type: ignore[arg-type]
            media=self.media,
            api_token="top-secret-token-xyz",
        )
        auth_port = auth_srv.server_address[1]
        auth_base = f"http://127.0.0.1:{auth_port}"
        t = threading.Thread(target=auth_srv.serve_forever, daemon=True)
        t.start()
        try:
            # /healthz and / stay accessible without token
            with urllib.request.urlopen(f"{auth_base}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)

            # /api/info requires auth -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{auth_base}/api/info", timeout=3)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Valid Bearer token -> 200
            req_ok = urllib.request.Request(
                f"{auth_base}/api/info",
                headers={"Authorization": "Bearer top-secret-token-xyz"},
            )
            with urllib.request.urlopen(req_ok, timeout=3) as resp:
                self.assertEqual(resp.status, 200)

            # Session cookie unlock endpoint -> HttpOnly cookie unlocks /api/diagnostics
            req_sess = urllib.request.Request(
                f"{auth_base}/api/auth/session",
                data=json.dumps({"token": "top-secret-token-xyz"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_sess, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                set_cookie = resp.headers.get("Set-Cookie", "")
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Lax", set_cookie)
                cookie_pair = set_cookie.split(";", 1)[0]

            req_diag = urllib.request.Request(f"{auth_base}/api/diagnostics", headers={"Cookie": cookie_pair})
            with urllib.request.urlopen(req_diag, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            auth_srv.shutdown()
            auth_srv.server_close()

    def test_offline_diagnostics_analyze_endpoint(self) -> None:
        sample_log = (
            "2026-12-24 18:00:00,000 INFO pppp_cam_bridge.pppp: Logged in to PTZA-123456-ABCDE (ticket=deadbeef)\n"
            "2026-12-24 18:00:20,000 ERROR pppp_cam_bridge.pppp: Binary authentication failed for PTZA-123456-ABCDE (result=-1).\n"
        )
        res = self._post(
            "/api/diagnostics/analyze",
            {"log_text": sample_log, "redact_uids": True, "source": "sample.log"},
        )
        self.assertTrue(res["ok"])
        rep = res["report"]
        self.assertEqual(rep["health_status"], "unhealthy")
        self.assertNotIn("deadbeef", json.dumps(res))
        self.assertNotIn("123456-ABCDE", json.dumps(res))
        self.assertIn("AUTH_FAILED", res["text_report"])

        # Empty input must honestly return no_data
        empty_res = self._post("/api/diagnostics/analyze", {"log_text": ""})
        self.assertEqual(empty_res["report"]["health_status"], "no_data")

        # Non-string log_text -> 400
        code, body = self._post_raw("/api/diagnostics/analyze", json.dumps({"log_text": 12345}).encode("utf-8"))
        self.assertEqual(code, 400)
        self.assertEqual(body["error_detail"]["code"], "REQ_INVALID_LOG_TEXT")

        # Oversized (>512 KiB) -> 413
        code_big, body_big = self._post_raw("/api/diagnostics/analyze", b'{"log_text":"' + b"A" * 540000 + b'"}')
        self.assertEqual(code_big, 413)
        self.assertEqual(body_big["error_detail"]["code"], "REQ_PAYLOAD_TOO_LARGE")

    def test_snapshot_download_sanitizes_content_disposition(self) -> None:
        self.client.camera.uid_dashed = 'PTZA-123456-"bad\r\nX-Injected: 1'
        st, hdrs, jpg = self._get("/snapshot.jpg?download=1")
        self.assertEqual(st, 200)
        self.assertEqual(jpg, FAKE_JPEG)
        cd = hdrs.get("Content-Disposition", "")
        self.assertNotIn("\r", cd)
        self.assertNotIn("\n", cd)
        self.assertIsNone(hdrs.get("X-Injected"))


if __name__ == "__main__":
    unittest.main()
