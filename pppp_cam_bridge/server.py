"""Threaded HTTP server providing live MJPEG stream, snapshots, and REST control API."""

from __future__ import annotations

import json
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .pppp import PpppCameraClient
from .wifi import get_iface_state

log = logging.getLogger("pppp_cam_bridge.server")

WEB_DIR = Path(__file__).parent / "web"


class CameraHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], client: PpppCameraClient) -> None:
        self.client = client
        super().__init__(server_address, CameraRequestHandler)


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
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html)
            return

        if path == "/api/info":
            info = self.server.client.get_info()
            if self.server.client.iface:
                info["wifi_bridge"] = get_iface_state(self.server.client.iface)
            self._send_json(info)
            return

        if path == "/api/wifi/scan":
            try:
                networks = self.server.client.scan_wifi(timeout=5.0)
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
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(frame)))
            self.send_header("Cache-Control", "no-store")
            if qs.get("download") == ["1"]:
                cam_id = (
                    self.server.client.camera.uid_dashed
                    if self.server.client.camera
                    else "camera"
                )
                self.send_header("Content-Disposition", f'attachment; filename="{cam_id}-snapshot.jpg"')
            self.end_headers()
            self.wfile.write(frame)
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
                if "resolution" in body:
                    client.set_resolution(str(body["resolution"]))
                if "rotate" in body:
                    client.set_rotate(str(body["rotate"]))
                self._send_json({"ok": True, "resolution": client.resolution})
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


def run_server(client: PpppCameraClient, host: str = "127.0.0.1", port: int = 4000) -> CameraHTTPServer:
    srv = CameraHTTPServer((host, port), client)
    return srv
