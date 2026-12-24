"""Unit and integration tests for the CLI interface, offline diagnose command, and validation."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from pppp_cam_bridge.cli import main


class CliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            if stdin_text is not None:
                with patch("sys.stdin", io.StringIO(stdin_text)):
                    rc = main(argv)
            else:
                rc = main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_diagnose_log_file_text_and_json_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "bridge.log"
            log_file.write_text(
                "\n".join(
                    [
                        "2026-12-24 18:00:00,000 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)",
                        "2026-12-24 18:00:02,000 ERROR pppp_cam_bridge.pppp: Binary authentication failed for PTZA-123456-ABCDE (result=-1).",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            rc, out, err = self._run_cli(["diagnose", "--log-file", str(log_file)])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertIn("UNHEALTHY", out)
            self.assertIn("AUTH_FAILED", out)

            rc_fail, _out, _err = self._run_cli(["diagnose", "--log-file", str(log_file), "--fail-on", "error"])
            self.assertEqual(rc_fail, 1)

            out_json_path = Path(tmp) / "report.json"
            rc2, out2, _err2 = self._run_cli(
                ["diagnose", "--log-file", str(log_file), "--format", "json", "--output", str(out_json_path)]
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(out2, "")
            rep = json.loads(out_json_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["health_status"], "unhealthy")
            self.assertEqual(rep["findings"][0]["code"], "AUTH_FAILED")

    def test_diagnose_stdin_and_global_log_file_no_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_log = Path(tmp) / "app_run.jsonl"
            sample = "2026-12-24 18:05:00,000 INFO pppp_cam_bridge.pppp: Logged in (binary) to PTZA-123456-ABCDE\n"
            rc, out, err = self._run_cli(
                ["--log-format", "json", "--log-file", str(app_log), "diagnose", "--log-file", "-", "--json"],
                stdin_text=sample,
            )
            self.assertEqual(rc, 0, err)
            rep = json.loads(out)
            self.assertEqual(rep["health_status"], "healthy")
            self.assertEqual(rep["lifecycle"]["logins_succeeded"], 1)

    def test_diagnose_validate_config_offline(self) -> None:
        rc_ok, out_ok, _ = self._run_cli(
            [
                "diagnose",
                "--validate-config",
                "--host",
                "127.0.0.1",
                "--port",
                "4000",
                "--camera-ip",
                "192.168.1.50",
                "--iface",
                "wlan_cam",
                "--json",
            ]
        )
        self.assertEqual(rc_ok, 0)
        data_ok = json.loads(out_ok)
        self.assertTrue(data_ok["config_validation"]["valid"])

        rc_bad, out_bad, _ = self._run_cli(
            [
                "diagnose",
                "--validate-config",
                "--port",
                "70000",
                "--iface",
                "../bad",
                "--json",
            ]
        )
        self.assertEqual(rc_bad, 1)
        data_bad = json.loads(out_bad)
        self.assertFalse(data_bad["config_validation"]["valid"])
        self.assertEqual(data_bad["health_status"], "unhealthy")

    def test_diagnose_without_inputs_returns_structured_error(self) -> None:
        rc, out, err = self._run_cli(["diagnose", "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_detail"]["code"], "DIAG_NO_INPUT")

    def test_cli_validation_rejects_bad_args_cleanly(self) -> None:
        rc, _out, err = self._run_cli(["serve", "--port", "99999"])
        self.assertEqual(rc, 2)
        self.assertIn("CFG_INVALID_PORT", err)

        rc2, _out2, err2 = self._run_cli(["record", "--seconds", "-5"])
        self.assertEqual(rc2, 2)
        self.assertIn("CFG_OUT_OF_RANGE", err2)

        rc3, _out3, err3 = self._run_cli(["wifi-down", "--iface", "../etc", "--json"])
        self.assertEqual(rc3, 2)
        payload = json.loads(err3)
        self.assertEqual(payload["error_detail"]["code"], "CFG_INVALID_IFACE")

    def test_qr_subcommand_renders_terminal_art(self) -> None:
        rc, out, err = self._run_cli(["qr", "PTZA-123456-ABCDE"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("QR payload: PTZA-123456-ABCDE", out)

    def test_pair_requires_wifi_password_from_cli_or_env(self) -> None:
        with patch.dict("os.environ", {}, clear=False):
            import os

            os.environ.pop("PPPP_WIFI_PASSWORD", None)
            rc, _out, err = self._run_cli(["pair", "--ssid", "MyHome24"])
            self.assertEqual(rc, 2)
            self.assertIn("CFG_MISSING_CREDENTIAL", err)

    def test_diagnose_config_file_validation_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "bridge.json"
            cfg.write_text(json.dumps({"host": "127.0.0.1", "port": 4000, "protocol": "auto"}), encoding="utf-8")
            rc, out, err = self._run_cli(["diagnose", "--config-file", str(cfg), "--json"])
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertTrue(data["config_validation"]["valid"])

            bad_cfg = Path(tmp) / "bad.json"
            bad_cfg.write_text(json.dumps({"port": 0, "camera_ip": "bad"}), encoding="utf-8")
            rc_bad, out_bad, _ = self._run_cli(["diagnose", "--config-file", str(bad_cfg), "--json"])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(json.loads(out_bad)["config_validation"]["valid"])

            rc_miss, _o, err_miss = self._run_cli(["diagnose", "--config-file", str(Path(tmp) / "missing.json"), "--json"])
            self.assertEqual(rc_miss, 1)
            self.assertEqual(json.loads(err_miss)["error_detail"]["code"], "DIAG_CONFIG_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
