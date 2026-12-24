"""Unit and loopback integration tests for PPPP binary/JSON framing, cipher, parsers, and client."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
import unittest
from typing import Any

from pppp_cam_bridge.errors import REDACTED
from pppp_cam_bridge.pppp import (
    ACK_PEER_LIVEVIDEO_START,
    ACK_SYSTEM_STATUS_GET,
    ACK_SYSTEM_USER_CHK,
    CAM_MAGIC,
    CMD_PEER_LIVEVIDEO_START,
    CMD_SYSTEM_STATUS_GET,
    CMD_SYSTEM_USER_CHK,
    JSON_CMD_CHECK_USER,
    JSON_CMD_GET_PARMS,
    JSON_CMD_STREAM,
    JSON_PREAMBLE,
    JSON_START_CMD,
    PKT_DRW,
    PKT_LAN_SEARCH,
    PKT_P2P_RDY,
    PKT_PUNCH_PKT,
    START_CMD,
    VIDEO_MARKER,
    PpppCameraClient,
    build_ptz_passthrough,
    build_ptz_preset_passthrough,
    build_wifi_provision_payload,
    compute_motion_score,
    decode_transport_packet,
    decode_uid_bytes,
    describe_binary_ack_status,
    detect_camera_family,
    encode_transport_packet,
    encode_uid_bytes,
    format_timezone_offset,
    parse_dev_status,
    parse_wifi_scan,
    xor1_decode,
    xor1_encode,
    xq_decode,
    xq_encode,
)
from pppp_cam_bridge.wifi import _unescape_nmcli_fields, derive_local_mac, parse_dual_sta_support

LOOPBACK_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + (b"\x11" * 32) + b"\xff\xd9"


class _LoopbackMockCamera:
    """Strictly localhost 127.0.0.1 mock PPPP responder for deterministic integration tests."""

    def __init__(
        self,
        *,
        prefix: str = "PTZA",
        protocol: str = "binary",
        accept_auth: bool = True,
        encryption: str = "none",
    ) -> None:
        self.prefix = prefix
        self.protocol = protocol
        self.accept_auth = accept_auth
        self.encryption = encryption
        self.uid_bytes = encode_uid_bytes(prefix, 123456, "ABCDE")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._out_idx = 0
        self.commands_seen: list[Any] = []
        self.json_pros_seen: list[str] = []

    def _send(self, addr: tuple[str, int], pkt: bytes) -> None:
        self.sock.sendto(encode_transport_packet(pkt, self.encryption), addr)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()

    def _send_drw(self, addr: tuple[str, int], ch: int, body: bytes, idx: int | None = None) -> None:
        seq = self._out_idx if idx is None else idx
        if idx is None:
            self._out_idx = (self._out_idx + 1) & 0xFFFF
        pkt = struct.pack(">BBHBBH", CAM_MAGIC, PKT_DRW, 4 + len(body), 0xD1, ch, seq) + body
        self._send(addr, pkt)

    def _send_binary_ack(self, addr: tuple[str, int], ack_cmd: int, payload: bytes, tok: bytes = b"\x00\x00\x00\x00") -> None:
        enc = xq_encode(payload, 4) if payload else b""
        body = struct.pack("<2s3H", START_CMD, ack_cmd, len(payload) + 4, 0) + tok + enc
        self._send_drw(addr, 0, body)

    def _send_json_resp(self, addr: tuple[str, int], obj: dict[str, Any]) -> None:
        raw = json.dumps(obj).encode("utf-8")
        body = JSON_PREAMBLE + struct.pack("<I", len(raw)) + raw
        self._send_drw(addr, 0, body)

    def _send_two_frames(self, addr: tuple[str, int]) -> None:
        half = len(LOOPBACK_JPEG) // 2
        hdr = VIDEO_MARKER + b"\x03" + b"\x00" * 11 + struct.pack("<I", len(LOOPBACK_JPEG)) + b"\x00" * 12
        self._send_drw(addr, 1, hdr + LOOPBACK_JPEG[:half], idx=0)
        self._send_drw(addr, 1, LOOPBACK_JPEG[half:], idx=1)
        # Boundary of next frame completes frame 0
        self._send_drw(addr, 1, hdr + LOOPBACK_JPEG, idx=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw_data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            dec = decode_transport_packet(raw_data, self.encryption)
            if dec is None:
                continue
            _, data = dec
            ptype = data[1]
            if ptype == PKT_LAN_SEARCH:
                self._send(addr, struct.pack(">BBH", CAM_MAGIC, PKT_PUNCH_PKT, 20) + self.uid_bytes)
            elif ptype == PKT_PUNCH_PKT:
                self._send(addr, struct.pack(">BBH", CAM_MAGIC, PKT_P2P_RDY, 20) + self.uid_bytes)
            elif ptype == PKT_DRW and len(data) >= 8 and data[5] == 0:
                plen = struct.unpack_from(">H", data, 2)[0]
                pl = data[8 : 4 + plen]
                if pl[:2] == START_CMD and len(pl) >= 12:
                    _, cmd, _, _ = struct.unpack_from("<2s3H", pl, 0)
                    self.commands_seen.append(cmd)
                    if cmd == CMD_SYSTEM_USER_CHK:
                        if self.accept_auth:
                            self._send_binary_ack(addr, ACK_SYSTEM_USER_CHK, struct.pack("<i4s", 0, b"\xaa\xbb\xcc\xdd"))
                        else:
                            self._send_binary_ack(addr, ACK_SYSTEM_USER_CHK, struct.pack("<i4s", 1, b"\x00\x00\x00\x00"))
                    elif cmd == CMD_SYSTEM_STATUS_GET:
                        raw_status = bytes.fromhex("5d0f0202401f0000808fffff" + "00" * 112)
                        self._send_binary_ack(addr, ACK_SYSTEM_STATUS_GET, raw_status)
                    elif cmd == CMD_PEER_LIVEVIDEO_START:
                        self._send_binary_ack(addr, ACK_PEER_LIVEVIDEO_START, b"\x00\x00\x00\x00")
                        self._send_two_frames(addr)
                elif pl[:2] == JSON_START_CMD and len(pl) >= 12:
                    jlen = struct.unpack_from("<I", pl, 4)[0]
                    obj = json.loads(pl[8 : 8 + jlen].decode("utf-8"))
                    cmd_id = obj.get("cmd")
                    self.commands_seen.append(cmd_id)
                    if isinstance(obj.get("pro"), str):
                        self.json_pros_seen.append(obj["pro"])
                    if cmd_id == JSON_CMD_CHECK_USER:
                        self._send_json_resp(addr, {"cmd": JSON_CMD_CHECK_USER, "result": 0 if self.accept_auth else -1})
                    elif cmd_id == JSON_CMD_GET_PARMS:
                        self._send_json_resp(
                            addr,
                            {
                                "cmd": JSON_CMD_GET_PARMS,
                                "sysver": "1.0.9",
                                "pwd": "secret_cam_password",
                                "wifipwd": "secret_router_key",
                                "icut": 1,
                                "lamp": 0,
                            },
                        )
                    elif cmd_id == JSON_CMD_STREAM:
                        self._send_two_frames(addr)


class ProtocolTests(unittest.TestCase):
    def test_xq_roundtrip(self) -> None:
        samples = [
            b"",
            b"admin",
            b"0123456789abcdef",
            struct.pack(">32s128s", b"admin", b"admin"),
            bytes(range(256)),
        ]
        for s in samples:
            enc = xq_encode(s, 4)
            self.assertEqual(xq_decode(enc, 4), s)

    def test_uid_roundtrip_and_sanitization(self) -> None:
        raw = encode_uid_bytes("PTZA", 123456, "ABCDE")
        self.assertEqual(len(raw), 20)
        prefix, serial, suffix, dashed, compact = decode_uid_bytes(raw)
        self.assertEqual(prefix, "PTZA")
        self.assertEqual(serial, 123456)
        self.assertEqual(suffix, "ABCDE")
        self.assertEqual(dashed, "PTZA-123456-ABCDE")
        self.assertEqual(compact, "PTZA123456ABCDE")

        # Control chars / header injection characters must be stripped from decoded UIDs
        crafted = struct.pack(">4sQ8s", b'PT"\r', 42, b"AB\nCD")
        _, _, _, safe_dashed, _ = decode_uid_bytes(crafted)
        self.assertNotIn("\r", safe_dashed)
        self.assertNotIn("\n", safe_dashed)
        self.assertNotIn('"', safe_dashed)

    def test_parse_dev_status_and_fractional_timezones(self) -> None:
        raw = bytes.fromhex("5d0f0202401f0000808fffff" + "00" * 112)
        st = parse_dev_status(raw)
        self.assertEqual(st["firmware"], "2.2.15.93")
        self.assertEqual(st["bat_level_mv"], 8000)
        self.assertEqual(st["timezone"], "UTC+8")

        self.assertEqual(format_timezone_offset(0), "UTC+0")
        self.assertEqual(format_timezone_offset(18000), "UTC-5")
        self.assertEqual(format_timezone_offset(-19800), "UTC+05:30")
        self.assertEqual(format_timezone_offset(12600), "UTC-03:30")
        self.assertIsNone(format_timezone_offset(999999))

    def test_parse_wifi_scan(self) -> None:
        rec = bytearray(0x5C)
        rec[:12] = b"HomeWiFi_24G"
        rec[0x40:0x46] = bytes.fromhex("001122334455")
        struct.pack_into("<IiiII", rec, 0x48, 4, -45, 0, 1, 6)
        items = parse_wifi_scan(1, bytes(rec))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["ssid"], "HomeWiFi_24G")
        self.assertEqual(items[0]["bssid"], "00:11:22:33:44:55")
        self.assertEqual(items[0]["rssi"], -45)
        self.assertEqual(items[0]["channel"], 6)

    def test_build_wifi_provision_payload(self) -> None:
        pl = build_wifi_provision_payload("MyHome24", "secretpass", channel=6)
        self.assertEqual(len(pl), 0x108)
        self.assertEqual(pl[0x0C], 6)
        self.assertEqual(pl[0x14], 1)
        self.assertTrue(pl[0x18:0x38].startswith(b"MyHome24\x00"))
        self.assertTrue(pl[0x38:0xB8].startswith(b"secretpass\x00"))
        self.assertTrue(pl[0xC8:0xD8].startswith(b"0.255.255.255\x00"))

        with self.assertRaises(ValueError):
            build_wifi_provision_payload("", "secretpass")
        with self.assertRaises(ValueError):
            build_wifi_provision_payload("Home", "secretpass", channel=99)

    def test_ptz_passthrough(self) -> None:
        pl = build_ptz_passthrough(0)  # UP
        length = struct.unpack_from("<I", pl, 0)[0]
        self.assertEqual(length, len(pl) - 4)
        start, cmd, dlen, dest = struct.unpack_from(">4H", pl, 4)
        self.assertEqual(start, 0x010A)
        self.assertEqual(cmd, 0x5049)
        self.assertEqual(dest, 0xFFFF)
        self.assertEqual(dlen, 16)

    def test_wifi_helpers(self) -> None:
        self.assertEqual(derive_local_mac("00:11:22:33:44:50"), "02:11:22:33:44:51")
        parts = _unescape_nmcli_fields(r" :PTZA123456ABCDE:aa\:bb\:cc\:dd\:ee\:ff::64:1:2412 MHz")
        self.assertEqual(parts[1], "PTZA123456ABCDE")
        self.assertEqual(parts[2], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(parts[3], "")

        sample_iw = (
            "\tvalid interface combinations:\n"
            "\t\t * #{ managed } <= 2, #{ P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,\n"
            "\t\t   total <= 4, #channels <= 2\n"
            "\tHT Capability overrides:\n"
        )
        ok, msg = parse_dual_sta_support(sample_iw)
        self.assertTrue(ok, msg)

    def test_video_drw_16bit_wraparound_and_out_of_order_boundaries(self) -> None:
        client = PpppCameraClient(auto_stream=False)
        hdr1 = VIDEO_MARKER + b"\x03" + b"\x00" * 11 + struct.pack("<I", 4) + b"\x00" * 12
        hdr2 = VIDEO_MARKER + b"\x03" + b"\x00" * 11 + struct.pack("<I", 4) + b"\x00" * 12
        client._handle_video_drw(0xFFFE, hdr1 + b"\xff\xd8")
        client._handle_video_drw(0xFFFF, b"\xff\xd9")
        # Wraparound from 0xFFFF -> 0x0000 must increment epoch without UnboundLocalError
        client._handle_video_drw(0x0000, hdr2 + b"\xff\xd8\xff\xd9")
        self.assertEqual(client._video_epoch, 1)
        self.assertEqual(client.get_latest_frame(), b"\xff\xd8\xff\xd9")

        # Out-of-order boundary insertion must keep boundaries sorted
        client2 = PpppCameraClient(auto_stream=False)
        client2._handle_video_drw(2, hdr2 + b"\xff\xd8\xff\xd9")
        client2._handle_video_drw(1, b"\xff\xd9")
        client2._handle_video_drw(0, hdr1 + b"\xff\xd8")
        self.assertEqual(client2._video_boundaries, [0, 2])
        self.assertEqual(client2.get_latest_frame(), b"\xff\xd8\xff\xd9")

        # Unbounded non-marker chunks must be pruned cleanly
        client3 = PpppCameraClient(auto_stream=False)
        for i in range(700):
            client3._handle_video_drw(i, b"\x00" * 16)
        self.assertLessEqual(len(client3._video_chunks), 512)

    def test_concurrent_waiters_fifo_and_cleanup(self) -> None:
        client = PpppCameraClient(auto_stream=False)
        e1 = client._register_waiter(0x1108)
        e2 = client._register_waiter(0x1108)
        client._resolve_waiter(0x1108, "first")
        self.assertTrue(e1[0].is_set())
        self.assertEqual(e1[1], ["first"])
        self.assertFalse(e2[0].is_set())
        client._resolve_waiter(0x1108, "second")
        self.assertTrue(e2[0].is_set())
        self.assertEqual(e2[1], ["second"])
        client._unregister_waiter(0x1108, e1)
        self.assertNotIn(0x1108, client._waiters)

    def test_camera_family_detection(self) -> None:
        self.assertEqual(detect_camera_family("PTZA")["primary_app"], "YsxLite")
        self.assertEqual(detect_camera_family("PTZA")["protocol"], "binary")
        self.assertEqual(detect_camera_family("FTYC")["primary_app"], "FtyCamPro")
        self.assertEqual(detect_camera_family("DGOK")["protocol"], "json")
        self.assertEqual(detect_camera_family("DGOK")["default_password"], "6666")
        self.assertEqual(detect_camera_family("DGOK")["primary_app"], "HDWiFiCamPro")

    def test_motion_score_and_muxed_audio(self) -> None:
        base = b"\xff\xd8" + (b"\x10" * 1000) + b"\xff\xd9"
        same = b"\xff\xd8" + (b"\x10" * 1000) + b"\xff\xd9"
        changed = b"\xff\xd8" + (b"\xef" * 1450) + b"\xff\xd9"
        self.assertEqual(compute_motion_score(base, same), 0.0)
        self.assertGreater(compute_motion_score(base, changed), 25.0)

        client = PpppCameraClient(auto_stream=False)
        audio_hdr = VIDEO_MARKER + b"\x06" + b"\x00" * 27
        client._handle_video_drw(0, audio_hdr + b"\xd5\xd5\xd5\xd5")
        self.assertEqual(client.total_audio_bytes, 8)

    def test_loopback_binary_session_lifecycle_and_diagnostics(self) -> None:
        mock = _LoopbackMockCamera(prefix="PTZA", protocol="binary", accept_auth=True)
        mock.start()
        client = PpppCameraClient(
            camera_ip="127.0.0.1",
            discovery_port=mock.port,
            auto_stream=True,
        )
        client.start()
        try:
            seq, frame = client.wait_for_frame(0, timeout=4.0)
            self.assertGreaterEqual(seq, 1)
            self.assertEqual(frame, LOOPBACK_JPEG)
            self.assertTrue(client.logged_in)
            self.assertTrue(client.streaming)
            self.assertEqual(client.status.get("firmware"), "2.2.15.93")
            diag = client.get_diagnostics()
            self.assertEqual(diag["health_status"], "healthy")
            self.assertEqual(diag["session"]["camera_uid"], "PTZA-123456-ABCDE")
        finally:
            client.stop()
            mock.stop()

    def test_loopback_binary_auth_failure_does_not_bypass(self) -> None:
        mock = _LoopbackMockCamera(prefix="PTZA", protocol="binary", accept_auth=False)
        mock.start()
        client = PpppCameraClient(
            camera_ip="127.0.0.1",
            discovery_port=mock.port,
            auto_stream=True,
        )
        client.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not client.get_recent_errors():
                time.sleep(0.05)
            self.assertFalse(client.logged_in)
            self.assertFalse(client.streaming)
            self.assertNotIn(CMD_PEER_LIVEVIDEO_START, mock.commands_seen)
            errs = client.get_recent_errors()
            self.assertTrue(any(e["code"] == "AUTH_FAILED" for e in errs))
        finally:
            client.stop()
            mock.stop()

    def test_loopback_json_session_redacts_secrets_and_reports_clock_unsupported(self) -> None:
        mock = _LoopbackMockCamera(prefix="DGOK", protocol="json", accept_auth=True)
        mock.start()
        client = PpppCameraClient(
            camera_ip="127.0.0.1",
            discovery_port=mock.port,
            auto_stream=True,
        )
        client.start()
        try:
            seq, frame = client.wait_for_frame(0, timeout=4.0)
            self.assertGreaterEqual(seq, 1)
            self.assertEqual(frame, LOOPBACK_JPEG)
            self.assertEqual(client.active_protocol, "json")
            info = client.get_info()
            raw_json = info["status"]["raw_json"]
            self.assertEqual(raw_json["pwd"], REDACTED)
            self.assertEqual(raw_json["wifipwd"], REDACTED)
            self.assertNotIn("secret_cam_password", json.dumps(info))
            self.assertNotIn("secret_router_key", json.dumps(info))

            clk = client.sync_clock()
            self.assertFalse(clk["supported"])
            self.assertFalse(clk["synced"])
        finally:
            client.stop()
            mock.stop()

    def test_loopback_json_auth_failure_does_not_bypass(self) -> None:
        mock = _LoopbackMockCamera(prefix="DGOK", protocol="json", accept_auth=False)
        mock.start()
        client = PpppCameraClient(
            camera_ip="127.0.0.1",
            discovery_port=mock.port,
            auto_stream=True,
        )
        client.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not client.get_recent_errors():
                time.sleep(0.05)
            self.assertFalse(client.logged_in)
            self.assertFalse(client.streaming)
            self.assertNotIn(JSON_CMD_STREAM, mock.commands_seen)
            self.assertTrue(any(e["code"] == "AUTH_FAILED" for e in client.get_recent_errors()))
        finally:
            client.stop()
            mock.stop()

    def test_xor1_codec_and_loopback_xor1_session_and_presets(self) -> None:
        plain = bytes([CAM_MAGIC, PKT_LAN_SEARCH, 0, 0]) + b"hello_xor1_payload"
        enc = xor1_encode(plain)
        self.assertNotEqual(enc, plain)
        self.assertEqual(xor1_decode(enc), plain)
        self.assertEqual(decode_transport_packet(enc), ("xor1", plain))
        self.assertEqual(decode_transport_packet(plain), ("none", plain))

        self.assertEqual(describe_binary_ack_status(1), "UNAUTH")
        preset_pl = build_ptz_preset_passthrough("save", 2)
        self.assertEqual(len(preset_pl), 28)
        with self.assertRaises(ValueError):
            build_ptz_preset_passthrough("save", 9)

        # Full loopback integration over XOR1-encrypted JSON PPPP transport
        mock = _LoopbackMockCamera(prefix="DGB", protocol="json", accept_auth=True, encryption="xor1")
        mock.start()
        client = PpppCameraClient(
            camera_ip="127.0.0.1",
            discovery_port=mock.port,
            auto_stream=True,
        )
        client.start()
        try:
            seq, frame = client.wait_for_frame(0, timeout=4.0)
            self.assertGreaterEqual(seq, 1)
            self.assertEqual(frame, LOOPBACK_JPEG)
            self.assertEqual(client.active_encryption, "xor1")
            self.assertEqual(client.active_protocol, "json")
            info = client.get_info()
            self.assertEqual(info["encryption"], "xor1")
            self.assertGreater(info["telemetry"]["rx_packets"], 0)
            self.assertGreater(info["telemetry"]["tx_packets"], 0)

            # Verify JSON white-light uses documented camelCase "set_whiteLight"
            client.toggle_white_light()
            time.sleep(0.15)
            self.assertIn("set_whiteLight", mock.json_pros_seen)
        finally:
            client.stop()
            mock.stop()


if __name__ == "__main__":
    unittest.main()
