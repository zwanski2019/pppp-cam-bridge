"""Unit tests for structured errors, credential redaction, and JSONL logging."""

from __future__ import annotations

import json
import logging
import tempfile
import unittest
from pathlib import Path

from pppp_cam_bridge.errors import (
    REDACTED,
    AuthenticationError,
    BridgeError,
    BridgePermissionError,
    ConfigValidationError,
    DeviceTimeoutError,
    PayloadTooLargeError,
    configure_logging,
    detect_credential_patterns,
    redact_mapping,
    redact_text,
    structured_error_from_exception,
)


class ErrorAndRedactionTests(unittest.TestCase):
    def test_redact_text_masks_common_secret_patterns(self) -> None:
        samples = [
            ('{"cmd":114,"pwd":"mysecret","wifipwd":"router123"}', "mysecret", "router123"),
            ("Logged in (ticket=deadbeef) password=topsecret", "deadbeef", "topsecret"),
            ("pppp-cam-bridge pair --ssid Home --wifi-password supersecret -p camsecret", "supersecret", "camsecret"),
            ("Connecting http://admin:hunter2@192.168.1.10:4000/", "hunter2", None),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret", "eyJhbGciOiJIUzI1NiJ9.secret", None),
        ]
        for raw, s1, s2 in samples:
            out = redact_text(raw)
            self.assertNotIn(s1, out)
            if s2:
                self.assertNotIn(s2, out)
            self.assertIn(REDACTED, out)
            # Redaction must be strictly idempotent and leave zero unredacted patterns
            self.assertEqual(redact_text(out), out)
            self.assertEqual(detect_credential_patterns(out), [])

    def test_detect_credential_patterns_ignores_already_redacted(self) -> None:
        self.assertTrue(detect_credential_patterns("ticket=abcdef12"))
        self.assertTrue(detect_credential_patterns('{"wifipwd":"mywifi"}'))
        self.assertEqual(detect_credential_patterns(f"ticket={REDACTED}"), [])
        self.assertEqual(detect_credential_patterns(f'{{"wifipwd":"{REDACTED}"}}'), [])

    def test_redact_mapping_preserves_safe_keys(self) -> None:
        raw = {
            "authenticated": True,
            "auth_mode": "binary",
            "password_set": True,
            "pwd": "6666",
            "wifipwd": "MyRouterSecret",
            "nested": {"session_token": "abc123", "firmware": "1.2.3"},
        }
        clean = redact_mapping(raw)
        self.assertIs(clean["authenticated"], True)
        self.assertEqual(clean["auth_mode"], "binary")
        self.assertIs(clean["password_set"], True)
        self.assertEqual(clean["pwd"], REDACTED)
        self.assertEqual(clean["wifipwd"], REDACTED)
        self.assertEqual(clean["nested"]["session_token"], REDACTED)
        self.assertEqual(clean["nested"]["firmware"], "1.2.3")

    def test_error_hierarchy_backward_compat_and_redaction(self) -> None:
        cfg_err = ConfigValidationError("Invalid password=secretval", details={"pwd": "secretval", "port": 99999})
        self.assertIsInstance(cfg_err, ValueError)
        self.assertIsInstance(cfg_err, BridgeError)
        self.assertNotIn("secretval", str(cfg_err))
        d = cfg_err.to_dict()
        self.assertEqual(d["code"], "CFG_INVALID")
        self.assertEqual(d["details"]["pwd"], REDACTED)
        self.assertEqual(d["details"]["port"], 99999)

        self.assertIsInstance(DeviceTimeoutError("timed out"), TimeoutError)
        self.assertIsInstance(BridgePermissionError("need sudo"), PermissionError)
        self.assertEqual(PayloadTooLargeError("too big").http_status, 413)
        self.assertEqual(AuthenticationError("bad creds").category, "auth")

    def test_structured_error_from_stdlib_exceptions(self) -> None:
        self.assertEqual(structured_error_from_exception(PermissionError("denied"))["code"], "PRIVILEGE_REQUIRED")
        self.assertEqual(structured_error_from_exception(TimeoutError("slow"))["code"], "DEVICE_TIMEOUT")
        self.assertEqual(structured_error_from_exception(ValueError("bad"))["code"], "REQ_INVALID")
        self.assertEqual(structured_error_from_exception(FileNotFoundError("gone"))["code"], "NOT_FOUND")

    def test_jsonl_file_logging_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "bridge.jsonl"
            configure_logging(verbose=True, log_format="json", log_file=log_path)
            try:
                logger = logging.getLogger("pppp_cam_bridge.test")
                logger.warning(
                    "Login failed for pwd=my_raw_secret ticket=01020304",
                    extra={"error_code": "AUTH_FAILED", "category": "auth", "details": {"wifipwd": "key123"}},
                )
            finally:
                configure_logging(verbose=False, log_format="text", log_file=None)

            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["level"], "WARNING")
            self.assertEqual(rec["error_code"], "AUTH_FAILED")
            self.assertNotIn("my_raw_secret", rec["message"])
            self.assertNotIn("01020304", rec["message"])
            self.assertEqual(rec["details"]["wifipwd"], REDACTED)


if __name__ == "__main__":
    unittest.main()
