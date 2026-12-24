"""Unit tests for centralized configuration validation and secret resolution."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from pppp_cam_bridge.config import (
    ENV_CAM_PASSWORD,
    resolve_secret,
    validate_audio_codec,
    validate_bridge_config,
    validate_bssid,
    validate_camera_ip,
    validate_freq_mhz,
    validate_host,
    validate_iface_name,
    validate_port,
    validate_positive_float,
    validate_protocol,
    validate_resolution,
    validate_video_param,
    validate_wifi_channel,
    validate_wifi_credentials,
)
from pppp_cam_bridge.errors import ConfigValidationError


class ConfigValidationTests(unittest.TestCase):
    def test_validate_iface_name(self) -> None:
        self.assertEqual(validate_iface_name("wlan_cam"), "wlan_cam")
        self.assertEqual(validate_iface_name("wlp9s0f0.10"), "wlp9s0f0.10")
        self.assertEqual(validate_iface_name("", allow_empty=True), "")
        for bad in ("", "../etc", "a/b", "iface\nname", "toolonginterfacename", "..", "bad name"):
            with self.assertRaises(ConfigValidationError, msg=f"Should reject {bad!r}"):
                validate_iface_name(bad)

    def test_validate_camera_ip_and_host(self) -> None:
        self.assertEqual(validate_camera_ip("auto"), "auto")
        self.assertEqual(validate_camera_ip("192.168.238.1"), "192.168.238.1")
        with self.assertRaises(ConfigValidationError):
            validate_camera_ip("auto", allow_auto=False)
        with self.assertRaises(ConfigValidationError):
            validate_camera_ip("999.1.1.1")
        with self.assertRaises(ConfigValidationError):
            validate_camera_ip("not-an-ip")

        self.assertEqual(validate_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_host("::1"), "::1")
        self.assertEqual(validate_host("localhost"), "localhost")
        with self.assertRaises(ConfigValidationError):
            validate_host("bad host name")

    def test_validate_port_and_floats(self) -> None:
        self.assertEqual(validate_port(4000), 4000)
        self.assertEqual(validate_port("65535"), 65535)
        for bad in (0, -1, 65536, True, "abc"):
            with self.assertRaises(ConfigValidationError):
                validate_port(bad)

        self.assertEqual(validate_positive_float("2.5", "timeout", min_value=0.1, max_value=10.0), 2.5)
        for bad in (float("nan"), float("inf"), -1.0, 0.0, 100.0, False, "xyz"):
            with self.assertRaises(ConfigValidationError):
                validate_positive_float(bad, "timeout", min_value=0.1, max_value=10.0)

    def test_validate_wifi_and_video_params(self) -> None:
        self.assertEqual(validate_wifi_channel(0), 0)
        self.assertEqual(validate_wifi_channel(14), 14)
        for bad in (-1, 15, True, "bad"):
            with self.assertRaises(ConfigValidationError):
                validate_wifi_channel(bad)

        self.assertEqual(validate_wifi_credentials("Home24G", "pass1234"), ("Home24G", "pass1234"))
        with self.assertRaises(ConfigValidationError):
            validate_wifi_credentials("", "pass")
        # Multibyte UTF-8 exceeding 31 bytes (16 x 2-byte chars = 32 bytes)
        with self.assertRaises(ConfigValidationError):
            validate_wifi_credentials("é" * 16, "pass")
        with self.assertRaises(ConfigValidationError):
            validate_wifi_credentials("Home", "x" * 128)
        with self.assertRaises(ConfigValidationError):
            validate_wifi_credentials("Home\x00Bad", "pass")

        self.assertEqual(validate_bssid("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff")
        with self.assertRaises(ConfigValidationError):
            validate_bssid("not-a-mac")
        self.assertEqual(validate_freq_mhz(2437), 2437)
        with self.assertRaises(ConfigValidationError):
            validate_freq_mhz(900)

        self.assertEqual(validate_video_param("brightness", 128), 128)
        self.assertEqual(validate_video_param("rotate", "HV"), "hv")
        self.assertEqual(validate_video_param("resolution", "HD"), "hd")
        for field, bad_val in (("brightness", -1), ("brightness", 256), ("framerate", 0), ("rotate", "upsidedown"), ("unknown", 1)):
            with self.assertRaises(ConfigValidationError):
                validate_video_param(field, bad_val)

        self.assertEqual(validate_protocol("JSON"), "json")
        self.assertEqual(validate_resolution("VGA"), "vga")
        self.assertEqual(validate_audio_codec("ULAW"), "ulaw")

    def test_resolve_secret_precedence(self) -> None:
        with patch.dict(os.environ, {ENV_CAM_PASSWORD: "from_env"}, clear=False):
            self.assertEqual(resolve_secret("from_cli", ENV_CAM_PASSWORD), ("from_cli", "cli"))
            self.assertEqual(resolve_secret("", ENV_CAM_PASSWORD), ("from_env", "env"))
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENV_CAM_PASSWORD, None)
            self.assertEqual(resolve_secret("", ENV_CAM_PASSWORD), ("", "default"))
            with self.assertRaises(ConfigValidationError):
                resolve_secret("", ENV_CAM_PASSWORD, required=True)

    def test_validate_bridge_config_collects_all_errors(self) -> None:
        res = validate_bridge_config(
            {
                "host": "127.0.0.1",
                "port": 99999,
                "camera_ip": "not_an_ip",
                "iface": "../etc",
                "protocol": "auto",
            }
        )
        self.assertFalse(res["valid"])
        codes = {e["code"] for e in res["errors"]}
        self.assertIn("CFG_INVALID_PORT", codes)
        self.assertIn("CFG_INVALID_CAMERA_IP", codes)
        self.assertIn("CFG_INVALID_IFACE", codes)


if __name__ == "__main__":
    unittest.main()
