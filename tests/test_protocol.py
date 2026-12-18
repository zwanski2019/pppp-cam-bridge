"""Unit tests for PPPP binary framing, cipher, and parsers."""

import struct
import unittest

from pppp_cam_bridge.pppp import (
    PpppCameraClient,
    VIDEO_MARKER,
    build_ptz_passthrough,
    build_wifi_provision_payload,
    compute_motion_score,
    decode_uid_bytes,
    detect_camera_family,
    encode_uid_bytes,
    parse_dev_status,
    parse_wifi_scan,
    xq_decode,
    xq_encode,
)
from pppp_cam_bridge.wifi import _unescape_nmcli_fields, derive_local_mac, parse_dual_sta_support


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

    def test_uid_roundtrip(self) -> None:
        raw = encode_uid_bytes("PTZA", 123456, "ABCDE")
        self.assertEqual(len(raw), 20)
        prefix, serial, suffix, dashed, compact = decode_uid_bytes(raw)
        self.assertEqual(prefix, "PTZA")
        self.assertEqual(serial, 123456)
        self.assertEqual(suffix, "ABCDE")
        self.assertEqual(dashed, "PTZA-123456-ABCDE")
        self.assertEqual(compact, "PTZA123456ABCDE")

    def test_parse_dev_status(self) -> None:
        raw = bytes.fromhex(
            "5d0f0202401f0000808fffff" + "00" * 112
        )
        st = parse_dev_status(raw)
        self.assertEqual(st["firmware"], "2.2.15.93")
        self.assertEqual(st["bat_level_mv"], 8000)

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

    def test_video_drw_16bit_wraparound(self) -> None:
        client = PpppCameraClient(auto_stream=False)
        hdr1 = VIDEO_MARKER + b"\x03" + b"\x00" * 11 + struct.pack("<I", 4) + b"\x00" * 12
        hdr2 = VIDEO_MARKER + b"\x03" + b"\x00" * 11 + struct.pack("<I", 4) + b"\x00" * 12
        client._handle_video_drw(0xFFFE, hdr1 + b"\xff\xd8")
        client._handle_video_drw(0xFFFF, b"\xff\xd9")
        # Wraparound from 0xFFFF -> 0x0000 must increment epoch without UnboundLocalError
        client._handle_video_drw(0x0000, hdr2 + b"\xff\xd8\xff\xd9")
        self.assertEqual(client._video_epoch, 1)
        self.assertEqual(client.get_latest_frame(), b"\xff\xd8\xff\xd9")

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


if __name__ == "__main__":
    unittest.main()
