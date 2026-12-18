"""End-to-end HTTP server, MediaStore, and REST API tests using a mock camera client."""

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from pppp_cam_bridge.pppp import DiscoveredCamera, encode_uid_bytes
from pppp_cam_bridge.recorder import MediaStore
from pppp_cam_bridge.server import CameraHTTPServer

# Minimal valid JPEG bytes (SOI + APP0 + EOI) for HTTP/storage testing
FAKE_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + (b"\x00" * 64) + b"\xff\xd9"


class MockCameraClient:
    def __init__(self) -> None:
        self.iface = ""
        self.fps = 6.0
        self.resolution = "hd"
        self.audio_codec = "alaw"
        self.motion_threshold = 18.0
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
        return last_seq + 1, FAKE_JPEG

    def ptz_move(self, direction: str) -> None:
        self.actions.append(("ptz_move", direction))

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

    def sync_clock(self) -> dict[str, int]:
        self.actions.append(("sync_clock", None))
        return {"timestamp": 1700000000, "tz_west_seconds": 0}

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
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _get(self, path: str) -> tuple[int, str, bytes]:
        with urllib.request.urlopen(f"{self.base}{path}", timeout=3) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_ui_and_info_and_qr(self) -> None:
        st, ct, body = self._get("/")
        self.assertEqual(st, 200)
        self.assertIn("text/html", ct)
        self.assertIn(b"PPPP Cam Bridge", body)

        st, ct, body = self._get("/api/info")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertEqual(data["camera"]["uid_dashed"], "PTZA-123456-ABCDE")
        self.assertEqual(data["camera"]["family"]["primary_app"], "YsxLite")

        st, ct, svg = self._get("/api/qr.svg?target=uid")
        self.assertEqual(st, 200)
        self.assertIn("image/svg+xml", ct)
        self.assertTrue(svg.startswith(b"<svg "))

    def test_snapshot_gallery_and_path_traversal_guard(self) -> None:
        res = self._post("/api/snapshots", {})
        self.assertTrue(res["ok"])
        name = res["snapshot"]["name"]

        st, ct, jpg = self._get(f"/captures/{name}")
        self.assertEqual(st, 200)
        self.assertEqual(ct, "image/jpeg")
        self.assertEqual(jpg, FAKE_JPEG)

        # Path traversal attempt must return 404
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/captures/..%2F..%2Fetc%2Fpasswd")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

        req = urllib.request.Request(f"{self.base}/api/snapshots/{name}", method="DELETE")
        with urllib.request.urlopen(req, timeout=3) as resp:
            self.assertEqual(resp.status, 200)

    def test_recording_lifecycle_and_controls(self) -> None:
        st_rec = self._post("/api/record/start", {})
        self.assertTrue(st_rec["recording"])
        self.client.push_test_frame()
        self.client.push_test_frame()
        stop_rec = self._post("/api/record/stop", {})
        self.assertFalse(stop_rec["recording"])
        self.assertIsNotNone(stop_rec["saved"])
        rec_name = stop_rec["saved"]["name"]

        st, _ct, data = self._get(f"/recordings/{rec_name}")
        self.assertEqual(st, 200)
        self.assertEqual(data, FAKE_JPEG * 2)

        self.assertTrue(self._post("/api/ptz", {"direction": "left_right", "mode": "start"})["ok"])
        self.assertTrue(self._post("/api/video", {"brightness": 140, "contrast": 120})["ok"])
        self.assertTrue(self._post("/api/audio/codec", {"codec": "ulaw"})["ok"])
        self.assertEqual(self.client.audio_codec, "ulaw")
        self.assertTrue(self._post("/api/motion", {"threshold": 25})["ok"])
        self.assertEqual(self.client.motion_threshold, 25.0)


if __name__ == "__main__":
    unittest.main()
