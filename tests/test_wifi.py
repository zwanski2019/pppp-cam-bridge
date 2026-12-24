"""Unit tests for Linux Wi-Fi helpers, PHY parsing, DHCP bounds safety, and interface validation."""

from __future__ import annotations

import socket
import struct
import subprocess
import unittest
from unittest.mock import patch

from pppp_cam_bridge.errors import ConfigValidationError, WifiBridgeError
from pppp_cam_bridge.wifi import (
    _run,
    check_dual_sta_support,
    ensure_nm_unmanaged,
    get_iface_state,
    parse_dhcp_packet,
    parse_nmcli_wifi_list,
    parse_primary_wifi_info,
    wifi_down,
)


class WifiTests(unittest.TestCase):
    def test_parse_primary_wifi_info_multi_phy_preserves_selected_phy(self) -> None:
        iw_dev = (
            "phy#0\n"
            "\tInterface wlp2s0\n"
            "\t\taddr aa:bb:cc:dd:ee:01\n"
            "\t\tssid HomeRouter5G\n"
            "phy#1\n"
            "\tInterface wlan1\n"
            "\t\taddr aa:bb:cc:dd:ee:02\n"
        )
        info = parse_primary_wifi_info(iw_dev)
        self.assertEqual(info["phy"], "phy0")
        self.assertEqual(info["iface"], "wlp2s0")
        self.assertEqual(info["mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(info["ssid"], "HomeRouter5G")

    def test_parse_primary_wifi_info_disconnected_fallback_and_empty(self) -> None:
        iw_dev = (
            "phy#2\n"
            "\tInterface wlan2\n"
            "\t\taddr 11:22:33:44:55:66\n"
        )
        info = parse_primary_wifi_info(iw_dev)
        self.assertEqual(info["phy"], "phy2")
        self.assertEqual(info["iface"], "wlan2")

        with self.assertRaises(WifiBridgeError):
            parse_primary_wifi_info("")

    def test_parse_nmcli_wifi_list_sorting_and_filtering(self) -> None:
        sample = "\n".join(
            [
                r"*:HomeRouter:11\:22\:33\:44\:55\:66:WPA2:85:36:5180 MHz",
                r" :CoffeeShop:aa\:bb\:cc\:dd\:ee\:01::40:1:2412 MHz",
                r" :PTZA123456ABCDE:aa\:bb\:cc\:dd\:ee\:02::72:6:2437 MHz",
            ]
        )
        open_nets = parse_nmcli_wifi_list(sample, open_only=True)
        self.assertEqual(len(open_nets), 2)
        self.assertEqual(open_nets[0].ssid, "PTZA123456ABCDE")
        self.assertTrue(open_nets[0].likely_camera)
        self.assertEqual(open_nets[1].ssid, "CoffeeShop")
        self.assertFalse(open_nets[1].likely_camera)

    def test_parse_dhcp_packet_valid_and_malformed_bounds(self) -> None:
        xid = 0x11223344
        bootp = bytearray(240)
        struct.pack_into("!I", bootp, 4, xid)
        bootp[16:20] = socket.inet_aton("192.168.238.100")
        bootp[20:24] = socket.inet_aton("192.168.238.1")
        bootp[236:240] = b"\x63\x82\x53\x63"

        valid_opts = (
            bytes([53, 1, 2])
            + bytes([1, 4])
            + socket.inet_aton("255.255.255.0")
            + bytes([3, 4])
            + socket.inet_aton("192.168.238.1")
            + bytes([54, 4])
            + socket.inet_aton("192.168.238.1")
            + bytes([255])
        )
        parsed = parse_dhcp_packet(bytes(bootp) + valid_opts, xid=xid, src_ip="192.168.238.1")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        mtype, info = parsed
        self.assertEqual(mtype, 2)
        self.assertEqual(info["ip"], "192.168.238.100")
        self.assertEqual(info["prefix"], 24)
        self.assertEqual(info["camera_ip"], "192.168.238.1")

        # Truncated option length and short IP option must not raise IndexError/OSError
        malformed = bytes(bootp) + bytes([53, 1, 2, 1, 2, 255, 255, 54])
        parsed_bad = parse_dhcp_packet(malformed, xid=xid, src_ip="192.168.238.1")
        self.assertIsNotNone(parsed_bad)
        assert parsed_bad is not None
        self.assertEqual(parsed_bad[1]["mask"], "255.255.255.0")

        # Empty option 53 must safely return None
        empty_opt53 = bytes(bootp) + bytes([53, 0, 255])
        self.assertIsNone(parse_dhcp_packet(empty_opt53, xid=xid, src_ip="192.168.238.1"))

        # Wrong XID returns None
        self.assertIsNone(parse_dhcp_packet(bytes(bootp) + valid_opts, xid=0xDEADBEEF, src_ip="192.168.238.1"))

    def test_iface_validation_blocks_path_traversal(self) -> None:
        for bad in ("../../etc/passwd", "wlan/0", "wlan\nfoo", "interface_name_too_long"):
            with self.assertRaises(ConfigValidationError):
                get_iface_state(bad)
            with self.assertRaises(ConfigValidationError):
                ensure_nm_unmanaged(bad)
            with self.assertRaises(ConfigValidationError):
                wifi_down(bad)

    def test_missing_system_binary_raises_structured_error(self) -> None:
        with patch("subprocess.run", side_effect=FileNotFoundError("iw")):
            with self.assertRaises(WifiBridgeError) as ctx:
                _run(["iw", "dev"])
            self.assertEqual(ctx.exception.code, "SYS_BINARY_MISSING")

            ok, msg = check_dual_sta_support()
            self.assertFalse(ok)
            self.assertIn("iw", msg)

    def test_get_iface_state_slash32_does_not_crash(self) -> None:
        with patch("pathlib.Path.exists", return_value=True), \
             patch("pathlib.Path.read_text", return_value="02:11:22:33:44:55\n"), \
             patch("pppp_cam_bridge.wifi._run") as mock_run:
            mock_run.side_effect = [
                subprocess.CompletedProcess(["iw"], 0, stdout="Not connected.\n", stderr=""),
                subprocess.CompletedProcess(["ip"], 0, stdout="lo UNKNOWN 10.0.0.5/32\n", stderr=""),
            ]
            st = get_iface_state("wlan_cam")
            self.assertTrue(st["exists"])
            self.assertEqual(st["ip"], "10.0.0.5")
            self.assertEqual(st["prefix"], 32)
            self.assertEqual(st["camera_ip"], "10.0.0.5")


if __name__ == "__main__":
    unittest.main()
