"""Structured error taxonomy, credential redaction, and logging helpers.

Provides machine-readable error codes, remediation hints, automatic secret
redaction for logs/API responses/reports, and optional JSONL structured logging
using only the Python standard library.
"""

from __future__ import annotations

import datetime
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any

REDACTED = "[REDACTED]"

# Mapping keys that likely carry secrets or session tokens (case-insensitive substring match)
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "wifipwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "ticket",
    "apikey",
    "api_key",
    "psk",
    "credential",
    "private_key",
    "authorization",
)

# Keys whose names contain a token above only superficially (e.g. non-secret booleans/metadata)
_SAFE_KEY_ALLOWLIST: frozenset[str] = frozenset(
    {
        "auth",
        "authenticated",
        "auth_mode",
        "auth_status",
        "auth_ok",
        "password_set",
        "has_password",
        "password_source",
        "pwd_set",
        "token_count",
    }
)

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "json_secret",
        re.compile(
            r'("(?:pwd|wifipwd|password|wifi_password|passwd|passphrase|secret|token|ticket|psk|api_key|apikey)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"',
            re.IGNORECASE,
        ),
        rf'\1"{REDACTED}"',
    ),
    (
        "auth_header",
        re.compile(r"\b(Authorization\s*:\s*)(?:Bearer|Basic|Token)\s+\S+", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
    (
        "url_userinfo",
        re.compile(r"\b(https?://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE),
        rf"\1{REDACTED}\3",
    ),
    (
        "cli_flag_secret",
        re.compile(
            r"(?<!\S)(--wifi-password|--password|-p)(?:=|\s+)(?:\[REDACTED\]|\"[^\"]*\"|'[^']*'|[^\s]+)",
            re.IGNORECASE,
        ),
        rf"\1 {REDACTED}",
    ),
    (
        "kv_secret",
        re.compile(
            r"\b(password|passwd|pwd|wifipwd|wifi_password|passphrase|secret|token|ticket|psk|api_key|apikey)\s*([:=])\s*(?:\[REDACTED\]|\"[^\"]*\"|'[^']*'|[^\s,;)\]}]+)",
            re.IGNORECASE,
        ),
        rf"\1\2{REDACTED}",
    ),
)

_ALREADY_REDACTED_RE = re.compile(r"^(?:\[REDACTED\]|<redacted>|\*{3,}|x{4,})$", re.IGNORECASE)


def _is_sensitive_key(key: str) -> bool:
    low = key.strip().lower()
    if low in _SAFE_KEY_ALLOWLIST:
        return False
    return any(tok in low for tok in _SENSITIVE_KEY_TOKENS)


def redact_text(text: str) -> str:
    """Redact credentials, passwords, Wi-Fi keys, and session tickets from freeform text."""
    if not text:
        return text
    out = text
    for _name, pattern, repl in _CREDENTIAL_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def detect_credential_patterns(text: str) -> list[str]:
    """Return names of unredacted credential patterns found in ``text`` (never returns values)."""
    if not text:
        return []
    hits: list[str] = []
    for name, pattern, _repl in _CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0)
            # Extract trailing value segment to ignore already-redacted placeholders
            if REDACTED in raw or "<redacted>" in raw.lower():
                continue
            groups = [g for g in match.groups() if g is not None]
            if groups and _ALREADY_REDACTED_RE.match(groups[-1].strip("\"'")):
                continue
            if name not in hits:
                hits.append(name)
            break
    return hits


def redact_mapping(obj: Any) -> Any:
    """Recursively redact sensitive keys and credential patterns in nested structures."""
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_sensitive_key(key_str) and v not in (None, "", False):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = redact_mapping(v)
        return sanitized
    if isinstance(obj, list):
        return [redact_mapping(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_mapping(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


class BridgeError(Exception):
    """Base structured exception with stable error code, category, and remediation guidance."""

    default_code: str = "BRIDGE_ERROR"
    default_category: str = "general"
    default_severity: str = "error"
    default_http_status: int = 500
    default_remediation: str = "Inspect application logs or run `pppp-cam-bridge diagnose --log-file <path>`."

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        remediation: str | None = None,
        details: dict[str, Any] | None = None,
        http_status: int | None = None,
    ) -> None:
        safe_msg = redact_text(str(message))
        super().__init__(safe_msg)
        self.message = safe_msg
        self.code = code or self.default_code
        self.category = category or self.default_category
        self.severity = severity or self.default_severity
        self.remediation = remediation or self.default_remediation
        self.details: dict[str, Any] = redact_mapping(details) if details else {}
        self.http_status = http_status if http_status is not None else self.default_http_status

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "remediation": self.remediation,
            "details": self.details,
        }


class ConfigValidationError(BridgeError, ValueError):
    """Raised when CLI, server, client, or Wi-Fi configuration fails validation."""

    default_code = "CFG_INVALID"
    default_category = "config"
    default_http_status = 400
    default_remediation = "Fix the invalid configuration argument and retry. Run with --help to inspect valid ranges."


class AuthenticationError(BridgeError, RuntimeError):
    """Raised when authenticated camera login fails or is rejected."""

    default_code = "AUTH_FAILED"
    default_category = "auth"
    default_http_status = 401
    default_remediation = (
        "Verify the camera username and password (prefer PPPP_CAM_PASSWORD over CLI flags) "
        "and confirm the protocol mode matches your camera family."
    )


class ProtocolError(BridgeError, RuntimeError):
    """Raised on PPPP framing, protocol mismatch, or unsupported command errors."""

    default_code = "PROTO_ERROR"
    default_category = "protocol"
    default_http_status = 502
    default_remediation = "Verify camera connectivity and try setting --protocol binary or --protocol json explicitly."


class DeviceTimeoutError(BridgeError, TimeoutError):
    """Raised when a configured camera does not reply within the configured timeout."""

    default_code = "DEVICE_TIMEOUT"
    default_category = "network"
    default_http_status = 504
    default_remediation = (
        "Confirm the camera is powered on and reachable on the selected interface, "
        "and check whether a local firewall is dropping high-port UDP replies."
    )


class WifiBridgeError(BridgeError, RuntimeError):
    """Raised when dual-STA Wi-Fi bridge operations fail."""

    default_code = "WIFI_ERROR"
    default_category = "wifi"
    default_http_status = 500
    default_remediation = "Run `pppp-cam-bridge check` and verify `iw`, `ip`, and `nmcli` are installed and operational."


class BridgePermissionError(BridgeError, PermissionError):
    """Raised when privileged network or interface operations lack required capabilities."""

    default_code = "PRIVILEGE_REQUIRED"
    default_category = "system"
    default_http_status = 403
    default_remediation = (
        "Run with appropriate privileges (e.g. CAP_NET_RAW for raw sockets or sudo/CAP_NET_ADMIN for virtual Wi-Fi)."
    )


class MediaStorageError(BridgeError, RuntimeError):
    """Raised when snapshot or recording storage/encoding operations fail."""

    default_code = "MEDIA_ERROR"
    default_category = "media"
    default_http_status = 500
    default_remediation = "Check free disk space, directory permissions, and ffmpeg availability in the media directory."


class RequestValidationError(BridgeError, ValueError):
    """Raised when an HTTP API request payload or query parameter is invalid."""

    default_code = "REQ_INVALID"
    default_category = "server"
    default_http_status = 400
    default_remediation = "Check the request JSON schema and field value bounds against the HTTP API documentation."


class PayloadTooLargeError(RequestValidationError):
    """Raised when an HTTP request body exceeds the maximum allowed size."""

    default_code = "REQ_PAYLOAD_TOO_LARGE"
    default_http_status = 413
    default_remediation = "Send a compact JSON request body smaller than 64 KiB."


class DiagnosticError(BridgeError, RuntimeError):
    """Raised when offline diagnostic analysis cannot read or parse its inputs."""

    default_code = "DIAG_ERROR"
    default_category = "diagnostic"
    default_http_status = 400
    default_remediation = "Check that the specified log file path exists and is readable."


def structured_error_from_exception(exc: BaseException) -> dict[str, Any]:
    """Convert any exception into a redacted, structured error dictionary."""
    if isinstance(exc, BridgeError):
        return exc.to_dict()
    msg = redact_text(str(exc) or exc.__class__.__name__)
    if isinstance(exc, PermissionError):
        return BridgePermissionError(msg).to_dict()
    if isinstance(exc, TimeoutError):
        return DeviceTimeoutError(msg).to_dict()
    if isinstance(exc, ValueError):
        return RequestValidationError(msg).to_dict()
    if isinstance(exc, FileNotFoundError):
        return BridgeError(
            msg,
            code="NOT_FOUND",
            category="system",
            remediation="Verify the target file path or required system binary exists.",
            http_status=404,
        ).to_dict()
    return BridgeError(
        msg,
        code="UNEXPECTED_ERROR",
        category="general",
        details={"exception_type": exc.__class__.__name__},
    ).to_dict()


class RedactingFilter(logging.Filter):
    """Logging filter that redacts credentials before records are emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_text(rendered)
        record.args = None
        for attr in ("details", "error_detail"):
            val = getattr(record, attr, None)
            if val is not None:
                setattr(record, attr, redact_mapping(val))
        return True


class JsonLogFormatter(logging.Formatter):
    """Compact JSONL log formatter compatible with offline log diagnostics."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.datetime.fromtimestamp(record.created, tz=datetime.timezone.utc).isoformat(
            timespec="milliseconds"
        )
        entry: dict[str, Any] = {
            "timestamp": ts,
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        error_code = getattr(record, "error_code", None)
        if error_code:
            entry["error_code"] = str(error_code)
        category = getattr(record, "category", None)
        if category:
            entry["category"] = str(category)
        details = getattr(record, "details", None)
        if isinstance(details, dict) and details:
            entry["details"] = redact_mapping(details)
        if record.exc_info:
            entry["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(entry, ensure_ascii=False)


def configure_logging(
    verbose: bool = False,
    log_format: str = "text",
    log_file: str | Path | None = None,
) -> None:
    """Configure root logging with credential redaction and optional JSONL / file output."""
    fmt_key = (log_format or "text").strip().lower()
    if fmt_key not in ("text", "json"):
        raise ConfigValidationError(
            f"Unsupported log format: {log_format!r} (expected 'text' or 'json')",
            code="CFG_INVALID_LOG_FORMAT",
            details={"field": "log_format", "value": log_format},
        )

    level = logging.DEBUG if verbose else logging.INFO
    formatter: logging.Formatter = (
        JsonLogFormatter()
        if fmt_key == "json"
        else logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    redactor = RedactingFilter()

    handlers: list[logging.Handler] = []
    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redactor)
    handlers.append(stream_handler)

    if log_file:
        path = Path(log_file)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(path, encoding="utf-8")
        except OSError as exc:
            raise ConfigValidationError(
                f"Cannot open log file {path}: {exc}",
                code="CFG_LOG_FILE_UNWRITABLE",
                remediation="Verify the log file directory exists and is writable by the current user.",
                details={"field": "log_file", "path": str(path)},
            ) from exc
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        handlers.append(file_handler)

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
        try:
            existing.close()
        except Exception:
            pass
    root.setLevel(level)
    for h in handlers:
        root.addHandler(h)
