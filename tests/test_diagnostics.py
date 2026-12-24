"""Unit tests for strictly offline log diagnostics and runtime diagnostic snapshots."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pppp_cam_bridge.diagnostics import (
    REPORT_SCHEMA_VERSION,
    analyze_log_files,
    analyze_log_lines,
    build_runtime_diagnostics,
    format_prometheus_metrics,
    format_report_json,
    format_report_text,
    parse_log_line,
)
from pppp_cam_bridge.errors import REDACTED, DiagnosticError


class DiagnosticsTests(unittest.TestCase):
    def test_empty_logs_do_not_fabricate_results(self) -> None:
        report = analyze_log_lines([], source="empty.log")
        self.assertEqual(report.health_status, "no_data")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.recommendations, [])
        self.assertIsNone(report.time_window["first_timestamp"])
        self.assertIsNone(report.time_window["duration_seconds"])
        self.assertEqual(report.summary["parsed_lines"], 0)

    def test_unstructured_non_matching_lines_report_insufficient_data(self) -> None:
        report = analyze_log_lines(["just some random note", "another plain line"], source="misc.txt")
        self.assertEqual(report.health_status, "insufficient_data")
        self.assertEqual(report.summary["parsed_lines"], 0)
        self.assertEqual(report.summary["unparsed_lines"], 2)
        self.assertEqual(report.findings, [])

    def test_parse_multiple_log_formats(self) -> None:
        text_entry = parse_log_line(
            "2026-12-24 18:00:01,250 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)"
        )
        self.assertTrue(text_entry.parsed)
        self.assertEqual(text_entry.format_name, "text")
        self.assertEqual(text_entry.level, "INFO")

        jsonl_entry = parse_log_line(
            json.dumps(
                {
                    "timestamp": "2026-12-24T18:00:02.000+00:00",
                    "level": "ERROR",
                    "logger": "pppp_cam_bridge.pppp",
                    "message": "Binary authentication failed for PTZA-123456-ABCDE (result=-1).",
                    "error_code": "AUTH_FAILED",
                }
            )
        )
        self.assertTrue(jsonl_entry.parsed)
        self.assertEqual(jsonl_entry.format_name, "jsonl")
        self.assertEqual(jsonl_entry.error_code, "AUTH_FAILED")

        syslog_entry = parse_log_line(
            "2026-12-24T18:00:05+00:00 camhost python3[412]: 2026-12-24 18:00:05,000 WARNING pppp_cam_bridge.pppp: Camera keepalive timeout (no packets for 15s)"
        )
        self.assertTrue(syslog_entry.parsed)
        self.assertEqual(syslog_entry.format_name, "syslog+text")
        self.assertEqual(syslog_entry.level, "WARNING")

        docker_entry = parse_log_line(
            "pppp-cam-bridge  | 2026-12-24 18:00:10,000 INFO pppp_cam_bridge.recorder: Started mp4 recording -> /data/media/cam.mp4"
        )
        self.assertTrue(docker_entry.parsed)
        self.assertEqual(docker_entry.format_name, "docker+text")

    def test_healthy_session_log_analysis(self) -> None:
        lines = [
            "2026-12-24 18:00:00,000 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)",
            "2026-12-24 18:00:01,500 INFO pppp_cam_bridge.pppp: Logged in (binary) to PTZA-123456-ABCDE",
            "2026-12-24 18:00:10,500 INFO pppp_cam_bridge.recorder: Started mp4 recording -> ./media/recordings/test.mp4",
        ]
        report = analyze_log_lines(lines, source="healthy.log")
        self.assertEqual(report.health_status, "healthy")
        self.assertEqual(report.summary["parsed_lines"], 3)
        self.assertEqual(report.lifecycle["sessions_discovered"], 1)
        self.assertEqual(report.lifecycle["logins_succeeded"], 1)
        self.assertEqual(report.lifecycle["recordings_started"], 1)
        self.assertEqual(report.lifecycle["observed_protocols"], ["binary"])
        self.assertEqual(report.lifecycle["observed_cameras"], ["PTZA-123456-ABCDE"])
        self.assertEqual(report.time_window["duration_seconds"], 10.5)

    def test_error_detection_flapping_and_credential_leak_redaction(self) -> None:
        lines = [
            "2026-12-24 18:00:00,000 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)",
            "2026-12-24 18:00:01,000 INFO pppp_cam_bridge.pppp: Logged in to PTZA-123456-ABCDE (ticket=cafebabe)",
            "2026-12-24 18:00:20,000 WARNING pppp_cam_bridge.pppp: PPPP session error: Camera keepalive timeout (no packets for 15s)",
            "2026-12-24 18:00:25,000 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)",
            "2026-12-24 18:00:40,000 WARNING pppp_cam_bridge.pppp: PPPP session error: Camera keepalive timeout (no packets for 15s)",
            "2026-12-24 18:00:45,000 INFO pppp_cam_bridge.pppp: Discovered camera PTZA-123456-ABCDE at 192.168.1.50:51234 (protocol=binary)",
            "2026-12-24 18:01:00,000 WARNING pppp_cam_bridge.pppp: PPPP session error: Camera keepalive timeout (no packets for 15s)",
            "2026-12-24 18:01:05,000 ERROR pppp_cam_bridge.pppp: Binary authentication failed for PTZA-123456-ABCDE (result=-1).",
            "2026-12-24 18:01:10,000 WARNING pppp_cam_bridge.recorder: Recording pipe closed: broken pipe",
        ]
        report = analyze_log_lines(lines, source="faults.log", redact_uids=True)
        self.assertEqual(report.health_status, "unhealthy")
        codes = {f.code for f in report.findings}
        self.assertIn("AUTH_FAILED", codes)
        self.assertIn("PROTO_KEEPALIVE_TIMEOUT", codes)
        self.assertIn("SESSION_FLAPPING", codes)
        self.assertIn("MEDIA_RECORDING_PIPE_ERROR", codes)
        self.assertIn("SEC_CREDENTIAL_IN_LOG", codes)

        # Ensure raw ticket and unmasked UID NEVER appear in either JSON or text output
        json_out = format_report_json(report)
        text_out = format_report_text(report)
        for output in (json_out, text_out):
            self.assertNotIn("cafebabe", output)
            self.assertNotIn("123456-ABCDE", output)
            self.assertIn(REDACTED, output)
            self.assertIn("PTZA-******-*****", output)

        parsed_json = json.loads(json_out)
        self.assertEqual(parsed_json["schema_version"], REPORT_SCHEMA_VERSION)
        self.assertTrue(parsed_json["recommendations"])

    def test_analyze_log_files_and_missing_file_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.log"
            p.write_text(
                "2026-12-24 18:05:00,000 WARNING pppp_cam_bridge.wifi: Auto-WiFi reconnect pending: PermissionError\n",
                encoding="utf-8",
            )
            rep = analyze_log_files([p])
            self.assertEqual(rep.health_status, "unhealthy")
            codes = {f.code for f in rep.findings}
            self.assertIn("WIFI_PRIVILEGE_REQUIRED", codes)

            with self.assertRaises(DiagnosticError):
                analyze_log_files([Path(tmp) / "does-not-exist.log"])

    def test_build_runtime_diagnostics(self) -> None:
        healthy = build_runtime_diagnostics(
            client_info={
                "connected": True,
                "logged_in": True,
                "streaming": True,
                "protocol": "binary",
                "fps": 6.2,
                "total_frames": 100,
                "total_audio_bytes": 0,
                "audio_streaming": False,
                "last_error": None,
                "camera": {"uid_dashed": "PTZA-123456-ABCDE"},
                "iface": "wlan0",
            },
            recent_errors=[],
            recording_status={"recording": False, "ffmpeg_available": True, "last_error": None},
        )
        self.assertEqual(healthy["health_status"], "healthy")
        self.assertEqual(healthy["issues"], [])

        unauth = build_runtime_diagnostics(
            client_info={"connected": True, "logged_in": False, "streaming": False, "protocol": "json", "total_frames": 0},
            recent_errors=[{"code": "AUTH_FAILED", "remediation": "Check password"}],
            recording_status={"recording": False, "ffmpeg_available": False, "last_error": None},
        )
        self.assertEqual(unauth["health_status"], "unhealthy")
        self.assertTrue(any(i["code"] == "AUTH_NOT_COMPLETED" for i in unauth["issues"]))
        self.assertIn("Check password", unauth["recommendations"])

    def test_timeline_buckets_and_prometheus_metrics(self) -> None:
        lines = [
            "2026-12-24 18:00:01,000 INFO pppp_cam_bridge.pppp: Logged in (binary) to PTZA-123456-ABCDE",
            "2026-12-24 18:00:45,000 WARNING pppp_cam_bridge.pppp: Camera keepalive timeout",
            "2026-12-24 18:01:05,000 ERROR pppp_cam_bridge.pppp: Binary authentication failed",
        ]
        rep = analyze_log_lines(lines, source="tl.log")
        self.assertEqual(len(rep.timeline), 2)
        self.assertEqual(rep.timeline[0]["warning"], 1)
        self.assertEqual(rep.timeline[1]["error"], 1)

        prom = format_prometheus_metrics(
            client_info={
                "connected": True,
                "logged_in": True,
                "streaming": True,
                "protocol": "binary",
                "encryption": "xor1",
                "fps": 6.5,
                "motion_score": 12.0,
                "total_frames": 99,
                "total_audio_bytes": 1600,
                "telemetry": {"rx_packets": 200, "tx_packets": 50, "rx_bytes": 100000, "bitrate_kbps": 266.7, "dropped_frames": 1, "corrupt_frames": 0, "reconnect_count": 2, "active_stream_clients": 1, "active_audio_clients": 0},
            },
            recording_status={"recording": True},
            storage_stats={"disk_free_bytes": 104857600, "snapshot_count": 3, "recording_count": 2},
        )
        self.assertIn('pppp_cam_build_info{', prom)
        self.assertIn("pppp_cam_frames_total 99", prom)
        self.assertIn("pppp_cam_bitrate_kbps 266.70", prom)
        self.assertIn("pppp_cam_recording_active 1", prom)
        self.assertIn("pppp_cam_storage_free_bytes 104857600", prom)


if __name__ == "__main__":
    unittest.main()
