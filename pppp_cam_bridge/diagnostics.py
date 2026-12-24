"""Offline application log analyzer, diagnostic summary builder, and troubleshooting engine.

All log analysis functions operate strictly offline on existing log files or streams:
- Zero network sockets, zero network scanning, and zero device discovery.
- Automatic redaction of credentials, Wi-Fi passwords, and session tickets.
- Zero fabricated metrics: counts, timestamps, and findings reflect only observed inputs.
"""

from __future__ import annotations

import collections
import datetime
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, TextIO

from . import __version__
from .errors import (
    DiagnosticError,
    detect_credential_patterns,
    redact_mapping,
    redact_text,
)

REPORT_SCHEMA_VERSION = "1.0"

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "error": 1,
    "warning": 2,
    "info": 3,
}

# Standard Python logging format: "2026-12-24 18:05:30,123 WARNING pppp_cam_bridge.pppp: msg"
_TEXT_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\s+"
    r"(?P<logger>[A-Za-z0-9_.-]+):\s*(?P<msg>.*)$"
)

# journalctl / syslog wrapper: "Dec 24 18:05:30 host proc[123]: ..." or ISO prefix
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<bsd_ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"\S+\s+(?P<proc>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s*(?P<rest>.*)$"
)

# Docker compose prefix: "pppp-cam-bridge  | ..."
_DOCKER_PREFIX_RE = re.compile(r"^[A-Za-z0-9_.-]+\s+\|\s+(?P<rest>.*)$")

_UID_RE = re.compile(r"\b([A-Z]{3,4})-(\d{6})-([A-Z0-9]{4,8})\b")
_DISCOVERED_RE = re.compile(
    r"Discovered camera\s+(?P<uid>[A-Z0-9-]+)\s+at\s+(?P<endpoint>\S+)(?:\s+\(protocol=(?P<proto>binary|json)\))?",
    re.IGNORECASE,
)
_LOGIN_OK_RE = re.compile(r"Logged in\b", re.IGNORECASE)
_SESSION_CLOSED_RE = re.compile(r"Camera closed PPPP session", re.IGNORECASE)
_RECORDING_STARTED_RE = re.compile(r"Started\s+(mp4|mjpeg)\s+recording", re.IGNORECASE)


@dataclass(frozen=True)
class DiagnosticRule:
    code: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    recommendations: tuple[str, ...]
    error_codes: tuple[str, ...] = ()
    stop_further: bool = True


_RULES: tuple[DiagnosticRule, ...] = (
    DiagnosticRule(
        code="AUTH_FAILED",
        category="auth",
        severity="error",
        title="Camera authentication failed",
        pattern=re.compile(
            r"(?:authentication failed|login failed|login rejected|check_user failed|invalid credentials|failed to log in)",
            re.IGNORECASE,
        ),
        error_codes=("AUTH_FAILED",),
        recommendations=(
            "Verify the camera username and password match the device's configured credentials.",
            "Set credentials via PPPP_CAM_PASSWORD instead of passing -p on the command line.",
            "Confirm --protocol matches the camera family (binary for PTZA/FTYC/BATE; json for DGOK/DGOA/DGB).",
        ),
    ),
    DiagnosticRule(
        code="AUTH_TIMEOUT",
        category="auth",
        severity="error",
        title="Camera authentication timed out",
        pattern=re.compile(r"(?:login timed out|authentication timed out|no login ack|user_chk timeout)", re.IGNORECASE),
        error_codes=("AUTH_TIMEOUT",),
        recommendations=(
            "Confirm the camera completed the PPPP handshake and is not dropping control channel packets.",
            "If another app or viewer is currently connected to the camera, close it and retry.",
            "Try forcing --protocol binary or --protocol json explicitly if auto-detection selected the wrong flavor.",
        ),
    ),
    DiagnosticRule(
        code="PROTO_DISCOVERY_TIMEOUT",
        category="network",
        severity="error",
        title="Camera did not respond to PPPP UDP 32108 probe",
        pattern=re.compile(r"No PPPP camera responded at\s+\S+:32108", re.IGNORECASE),
        error_codes=("DEVICE_TIMEOUT", "PROTO_DISCOVERY_TIMEOUT"),
        recommendations=(
            "Verify the camera is powered on and reachable on the configured IP/interface.",
            "Stateful firewalls (ufw/nftables/firewalld) often drop PPPP replies from random high UDP ports; run with CAP_NET_RAW or verify firewall rules.",
            "Confirm --iface binds to the interface sharing the camera's subnet.",
        ),
    ),
    DiagnosticRule(
        code="PROTO_KEEPALIVE_TIMEOUT",
        category="network",
        severity="warning",
        title="PPPP session keepalive timeout",
        pattern=re.compile(r"Camera keepalive timeout", re.IGNORECASE),
        error_codes=("PROTO_KEEPALIVE_TIMEOUT",),
        recommendations=(
            "Check Wi-Fi signal strength between host and camera (or camera and 2.4 GHz router).",
            "Ensure power-saving mode on the Wi-Fi adapter is not interrupting the bridge link.",
            "Verify no IP conflict or concurrent client is disconnecting the camera session.",
        ),
    ),
    DiagnosticRule(
        code="WIFI_NO_DUAL_STA",
        category="wifi",
        severity="error",
        title="Wi-Fi adapter lacks dual-STA multi-channel concurrency",
        pattern=re.compile(
            r"(?:Adapter cannot keep internet while bridging|did not advertise managed<=2|interface combinations are not supported)",
            re.IGNORECASE,
        ),
        error_codes=("WIFI_NO_DUAL_STA",),
        recommendations=(
            "Run `pppp-cam-bridge check` to inspect driver interface combinations.",
            "Use a USB Wi-Fi adapter for the camera link, or provision the camera onto your 2.4 GHz router and connect over LAN.",
        ),
    ),
    DiagnosticRule(
        code="WIFI_PRIVILEGE_REQUIRED",
        category="system",
        severity="error",
        title="Insufficient privileges for raw socket or virtual interface operation",
        pattern=re.compile(
            r"(?:requires root privileges|PermissionError|Operation not permitted)",
            re.IGNORECASE,
        ),
        error_codes=("PRIVILEGE_REQUIRED",),
        recommendations=(
            "Grant CAP_NET_RAW (e.g. via systemd AmbientCapabilities=CAP_NET_RAW) for firewall-safe sockets.",
            "Virtual Wi-Fi creation (`wifi-up`/`wifi-down`) requires CAP_NET_ADMIN / sudo privileges.",
        ),
    ),
    DiagnosticRule(
        code="WIFI_ASSOC_FAILED",
        category="wifi",
        severity="error",
        title="Failed to associate virtual Wi-Fi interface with camera AP",
        pattern=re.compile(r"(?:Failed to associate\s+\S+\s+with|Could not find open camera AP)", re.IGNORECASE),
        error_codes=("WIFI_ASSOC_FAILED",),
        recommendations=(
            "Confirm the camera is powered on in open AP mode and within range.",
            "Pass --ssid explicitly if multiple open networks are nearby.",
            "Check `dmesg` for driver/channel-switching warnings on dual-STA concurrency.",
        ),
    ),
    DiagnosticRule(
        code="WIFI_DHCP_TIMEOUT",
        category="wifi",
        severity="warning",
        title="Camera AP DHCP lease timed out",
        pattern=re.compile(r"No DHCP offer received", re.IGNORECASE),
        error_codes=("WIFI_DHCP_TIMEOUT",),
        recommendations=(
            "Confirm the camera AP is running its DHCP server or check whether fallback 192.168.238.100/24 reached 192.168.238.1.",
            "Reset the bridge interface (`pppp-cam-bridge wifi-down` then `wifi-up`) if the link is stale.",
        ),
    ),
    DiagnosticRule(
        code="WIFI_RECONNECT_PENDING",
        category="wifi",
        severity="warning",
        title="Auto-Wi-Fi bridge connection pending or retrying",
        pattern=re.compile(r"(?:Auto-WiFi reconnect pending|Initial auto-WiFi pending)", re.IGNORECASE),
        error_codes=("WIFI_RECONNECT_PENDING",),
        recommendations=(
            "Verify the camera AP is active and that the host Wi-Fi adapter supports dual-STA mode.",
            "Inspect preceding error lines for privilege, association, or missing binary failures.",
        ),
    ),
    DiagnosticRule(
        code="SYS_BINARY_MISSING",
        category="system",
        severity="error",
        title="Required Linux networking binary missing",
        pattern=re.compile(
            r"(?:Required binary '(?:iw|ip|nmcli)' not found|No such file or directory:\s*'(?:iw|ip|nmcli)')",
            re.IGNORECASE,
        ),
        error_codes=("SYS_BINARY_MISSING",),
        recommendations=(
            "Install the missing system packages (`iw`, `iproute2`, `network-manager`) for Linux Wi-Fi bridging commands.",
        ),
    ),
    DiagnosticRule(
        code="MEDIA_FFMPEG_UNAVAILABLE",
        category="media",
        severity="warning",
        title="ffmpeg unavailable; recording fell back to raw MJPEG",
        pattern=re.compile(r"(?:ffmpeg failed to start|ffmpeg not found)", re.IGNORECASE),
        error_codes=("MEDIA_FFMPEG_UNAVAILABLE",),
        recommendations=(
            "Install `ffmpeg` and ensure it is on PATH to enable H.264 MP4 recording.",
            "Raw `.mjpeg` fallback recordings remain playable with `ffplay` or VLC.",
        ),
    ),
    DiagnosticRule(
        code="MEDIA_RECORDING_PIPE_ERROR",
        category="media",
        severity="error",
        title="Video recording encoder pipe failed",
        pattern=re.compile(r"(?:Recording pipe closed|ffmpeg exited with code)", re.IGNORECASE),
        error_codes=("MEDIA_RECORDING_PIPE_ERROR", "MEDIA_ERROR"),
        recommendations=(
            "Check available disk space and write permissions on the configured `--media-dir`.",
            "Verify your `ffmpeg` build includes `libx264` (`ffmpeg -encoders | grep libx264`).",
        ),
    ),
    DiagnosticRule(
        code="MEDIA_FRAME_LISTENER_ERROR",
        category="media",
        severity="warning",
        title="Frame listener callback raised an exception",
        pattern=re.compile(r"Frame listener error", re.IGNORECASE),
        error_codes=("MEDIA_FRAME_LISTENER_ERROR",),
        recommendations=(
            "Run with `-v` / `--verbose` to capture the full listener traceback and check disk/recorder health.",
        ),
    ),
    DiagnosticRule(
        code="PROTO_CLOCK_UNSUPPORTED",
        category="protocol",
        severity="info",
        title="Clock sync requested on unsupported JSON protocol",
        pattern=re.compile(r"Clock sync is not supported on JSON PPPP", re.IGNORECASE),
        error_codes=("PROTO_CLOCK_UNSUPPORTED",),
        recommendations=(
            "JSON PPPP cameras do not expose a documented clock-sync command in pppp-cam-bridge; sync via the device's documented NTP configuration if needed.",
        ),
    ),
    DiagnosticRule(
        code="NET_SOCKET_ERROR",
        category="network",
        severity="error",
        title="Network socket or interface binding error",
        pattern=re.compile(
            r"(?:Network is unreachable|No such device|Address already in use|SO_BINDTODEVICE|Errno 19|Errno 98|Errno 101)",
            re.IGNORECASE,
        ),
        error_codes=("NET_SOCKET_ERROR",),
        recommendations=(
            "Verify the configured `--iface` exists and is UP (`ip -brief addr`).",
            "If `--port` is already in use, select a free port with `--port <number>`.",
        ),
    ),
    DiagnosticRule(
        code="PROTO_SESSION_ERROR",
        category="protocol",
        severity="warning",
        title="PPPP camera session error (reconnecting)",
        pattern=re.compile(r"PPPP session error:", re.IGNORECASE),
        error_codes=("PROTO_ERROR",),
        recommendations=(
            "Review the error text in the sample evidence to determine whether the cause is network loss, timeout, or protocol mismatch.",
            "Enable `--log-format json -v` to capture structured error codes on future runs.",
        ),
    ),
)


@dataclass
class ParsedLogEntry:
    source: str
    line_number: int
    raw_line: str
    parsed: bool
    format_name: str
    timestamp: str | None = None
    timestamp_dt: datetime.datetime | None = None
    level: str | None = None
    logger: str | None = None
    message: str = ""
    error_code: str | None = None


@dataclass
class DiagnosticFinding:
    code: str
    category: str
    severity: str
    title: str
    count: int
    first_seen: str | None
    last_seen: str | None
    sample_evidence: list[dict[str, Any]]
    recommendations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "sample_evidence": self.sample_evidence,
            "recommendations": self.recommendations,
        }


@dataclass
class DiagnosticReport:
    schema_version: str
    generated_at: str
    mode: str
    sources: list[str]
    health_status: str
    status_reason: str
    time_window: dict[str, Any]
    summary: dict[str, Any]
    lifecycle: dict[str, Any]
    timeline: list[dict[str, Any]] = field(default_factory=list)
    findings: list[DiagnosticFinding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    config_validation: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tool_version": __version__,
            "generated_at": self.generated_at,
            "mode": self.mode,
            "sources": self.sources,
            "health_status": self.health_status,
            "status_reason": self.status_reason,
            "time_window": self.time_window,
            "summary": self.summary,
            "lifecycle": self.lifecycle,
            "timeline": self.timeline,
            "findings": [f.to_dict() for f in self.findings],
            "recommendations": self.recommendations,
        }
        if self.config_validation is not None:
            data["config_validation"] = self.config_validation
        return data


_TZ_NOCOLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")
_FRAC_SEC_RE = re.compile(r"\.(\d+)")


def _parse_iso_timestamp(ts: str) -> datetime.datetime | None:
    cleaned = ts.strip().replace(",", ".")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    cleaned = _TZ_NOCOLON_RE.sub(r"\1:\2", cleaned)
    # Python 3.9/3.10 fromisoformat requires 3 or 6 fractional digits
    cleaned = _FRAC_SEC_RE.sub(lambda m: "." + m.group(1).ljust(6, "0")[:6], cleaned)
    try:
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def _mask_uids(text: str) -> str:
    return _UID_RE.sub(lambda m: f"{m.group(1)}-******-*****", text)


def _sanitize_snippet(text: str, *, redact_uids: bool = False, max_len: int = 240) -> str:
    clean = redact_text(text.strip())
    if redact_uids:
        clean = _mask_uids(clean)
    if len(clean) > max_len:
        clean = clean[: max_len - 3] + "..."
    return clean


def _component_from_logger(logger_name: str | None) -> str:
    if not logger_name:
        return "unknown"
    if logger_name.startswith("pppp_cam_bridge."):
        return logger_name.split(".", 1)[1].split(".", 1)[0]
    if logger_name == "pppp_cam_bridge":
        return "core"
    return logger_name


def parse_log_line(line: str, *, source: str = "<memory>", line_number: int = 1) -> ParsedLogEntry:
    """Parse a single log line from JSONL, standard text, syslog/journald, or Docker formats."""
    stripped = line.rstrip("\r\n")
    if not stripped.strip():
        return ParsedLogEntry(
            source=source,
            line_number=line_number,
            raw_line=stripped,
            parsed=False,
            format_name="blank",
            message="",
        )

    candidate = stripped
    wrapper_ts: str | None = None
    wrapper_fmt = ""

    # Unwrap Docker Compose "<container> | <line>"
    m_docker = _DOCKER_PREFIX_RE.match(candidate)
    if m_docker:
        candidate = m_docker.group("rest")
        wrapper_fmt = "docker+"

    # Unwrap syslog / journalctl prefix if present
    m_sys = _SYSLOG_PREFIX_RE.match(candidate)
    if m_sys:
        wrapper_ts = m_sys.group("iso_ts") or m_sys.group("bsd_ts")
        candidate = m_sys.group("rest")
        wrapper_fmt += "syslog+"

    # 1. Try JSONL structured log record
    if candidate.startswith("{") and candidate.endswith("}"):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict) and ("message" in obj or "msg" in obj):
                ts_val = obj.get("timestamp") or obj.get("time") or wrapper_ts
                ts_str = str(ts_val) if ts_val is not None else None
                lvl = obj.get("level") or obj.get("levelname")
                lvl_norm = str(lvl).upper() if lvl else None
                if lvl_norm == "WARN":
                    lvl_norm = "WARNING"
                logger_name = obj.get("logger") or obj.get("name")
                msg = str(obj.get("message") if "message" in obj else obj.get("msg", ""))
                err_code = obj.get("error_code") or obj.get("code")
                return ParsedLogEntry(
                    source=source,
                    line_number=line_number,
                    raw_line=stripped,
                    parsed=True,
                    format_name=f"{wrapper_fmt}jsonl",
                    timestamp=ts_str,
                    timestamp_dt=_parse_iso_timestamp(ts_str) if ts_str else None,
                    level=lvl_norm,
                    logger=str(logger_name) if logger_name else None,
                    message=msg,
                    error_code=str(err_code) if err_code else None,
                )
        except ValueError:
            pass

    # 2. Try standard Python text logging format
    m_txt = _TEXT_LOG_RE.match(candidate)
    if m_txt:
        ts_str = m_txt.group("ts")
        lvl = m_txt.group("level").upper()
        if lvl == "WARN":
            lvl = "WARNING"
        return ParsedLogEntry(
            source=source,
            line_number=line_number,
            raw_line=stripped,
            parsed=True,
            format_name=f"{wrapper_fmt}text",
            timestamp=ts_str,
            timestamp_dt=_parse_iso_timestamp(ts_str),
            level=lvl,
            logger=m_txt.group("logger"),
            message=m_txt.group("msg"),
        )

    # 3. Unstructured line (keep honest: parsed=False, preserve message for explicit signature scan)
    return ParsedLogEntry(
        source=source,
        line_number=line_number,
        raw_line=stripped,
        parsed=False,
        format_name=f"{wrapper_fmt}unstructured",
        timestamp=wrapper_ts,
        timestamp_dt=_parse_iso_timestamp(wrapper_ts) if wrapper_ts else None,
        message=candidate,
    )


def analyze_log_lines(
    lines: Iterable[str],
    *,
    source: str = "<stream>",
    redact_uids: bool = False,
    max_evidence_per_finding: int = 5,
    config_validation: dict[str, Any] | None = None,
) -> DiagnosticReport:
    """Analyze an iterable of log lines strictly offline and return a DiagnosticReport."""
    return analyze_log_sources(
        [(source, lines)],
        redact_uids=redact_uids,
        max_evidence_per_finding=max_evidence_per_finding,
        config_validation=config_validation,
    )


def analyze_log_files(
    paths: Iterable[str | Path],
    *,
    redact_uids: bool = False,
    max_evidence_per_finding: int = 5,
    config_validation: dict[str, Any] | None = None,
) -> DiagnosticReport:
    """Read and analyze one or more existing application log files strictly offline."""
    sources: list[tuple[str, list[str]]] = []
    for raw_path in paths:
        p = Path(raw_path)
        if not p.exists():
            raise DiagnosticError(
                f"Log file does not exist: {p}",
                code="DIAG_LOG_NOT_FOUND",
                details={"path": str(p)},
            )
        if not p.is_file():
            raise DiagnosticError(
                f"Log path is not a regular file: {p}",
                code="DIAG_LOG_NOT_FILE",
                details={"path": str(p)},
            )
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise DiagnosticError(
                f"Cannot read log file {p}: {exc}",
                code="DIAG_LOG_UNREADABLE",
                details={"path": str(p)},
            ) from exc
        sources.append((str(p), text.splitlines()))
    return analyze_log_sources(
        sources,
        redact_uids=redact_uids,
        max_evidence_per_finding=max_evidence_per_finding,
        config_validation=config_validation,
    )


def analyze_log_stream(
    stream: TextIO,
    *,
    source: str = "<stdin>",
    redact_uids: bool = False,
    max_evidence_per_finding: int = 5,
    config_validation: dict[str, Any] | None = None,
) -> DiagnosticReport:
    """Analyze log lines from an open text stream (e.g. sys.stdin) strictly offline."""
    return analyze_log_sources(
        [(source, stream)],
        redact_uids=redact_uids,
        max_evidence_per_finding=max_evidence_per_finding,
        config_validation=config_validation,
    )


def analyze_log_sources(
    sources: Iterable[tuple[str, Iterable[str]]],
    *,
    redact_uids: bool = False,
    max_evidence_per_finding: int = 5,
    config_validation: dict[str, Any] | None = None,
) -> DiagnosticReport:
    """Core offline analyzer across one or more named log line iterables."""
    source_names: list[str] = []
    total_lines = 0
    non_empty_lines = 0
    parsed_lines = 0
    unparsed_lines = 0
    formats_seen: collections.Counter[str] = collections.Counter()
    level_counts: dict[str, int] = {
        "DEBUG": 0,
        "INFO": 0,
        "WARNING": 0,
        "ERROR": 0,
        "CRITICAL": 0,
    }
    component_counts: collections.Counter[str] = collections.Counter()

    first_ts: str | None = None
    last_ts: str | None = None
    first_dt: datetime.datetime | None = None
    last_dt: datetime.datetime | None = None

    # Observed lifecycle counters (strictly incremented only when matching lines occur)
    sessions_discovered = 0
    logins_succeeded = 0
    sessions_closed_by_camera = 0
    recordings_started = 0
    observed_protocols: set[str] = set()
    observed_cameras: set[str] = set()

    # Finding accumulators keyed by rule code
    buckets: dict[str, dict[str, Any]] = {}
    # Per-minute observed level counts (UTC YYYY-MM-DDTHH:MM)
    timeline_buckets: dict[str, dict[str, int]] = {}

    def _record_finding(
        *,
        code: str,
        category: str,
        severity: str,
        title: str,
        recommendations: Iterable[str],
        entry: ParsedLogEntry,
        note: str | None = None,
    ) -> None:
        bucket = buckets.get(code)
        if bucket is None:
            bucket = {
                "code": code,
                "category": category,
                "severity": severity,
                "title": title,
                "count": 0,
                "first_seen": entry.timestamp,
                "last_seen": entry.timestamp,
                "sample_evidence": [],
                "recommendations": list(recommendations),
            }
            buckets[code] = bucket
        bucket["count"] += 1
        if entry.timestamp:
            if bucket["first_seen"] is None:
                bucket["first_seen"] = entry.timestamp
            bucket["last_seen"] = entry.timestamp
        if len(bucket["sample_evidence"]) < max_evidence_per_finding:
            ev: dict[str, Any] = {
                "source": entry.source,
                "line": entry.line_number,
                "timestamp": entry.timestamp,
                "level": entry.level,
                "excerpt": _sanitize_snippet(entry.message or entry.raw_line, redact_uids=redact_uids),
            }
            if note:
                ev["note"] = note
            bucket["sample_evidence"].append(ev)

    for src_name, line_iter in sources:
        source_names.append(src_name)
        for line_no, raw in enumerate(line_iter, start=1):
            total_lines += 1
            entry = parse_log_line(raw, source=src_name, line_number=line_no)
            if entry.format_name == "blank":
                continue
            non_empty_lines += 1
            formats_seen[entry.format_name] += 1

            if entry.parsed:
                parsed_lines += 1
                if entry.level in level_counts:
                    level_counts[entry.level] += 1
                component_counts[_component_from_logger(entry.logger)] += 1
            else:
                unparsed_lines += 1

            if entry.timestamp:
                if first_ts is None:
                    first_ts = entry.timestamp
                last_ts = entry.timestamp
            if entry.timestamp_dt:
                if first_dt is None or entry.timestamp_dt < first_dt:
                    first_dt = entry.timestamp_dt
                if last_dt is None or entry.timestamp_dt > last_dt:
                    last_dt = entry.timestamp_dt
                if entry.parsed and entry.level in level_counts:
                    minute_key = entry.timestamp_dt.strftime("%Y-%m-%dT%H:%MZ")
                    tb = timeline_buckets.setdefault(
                        minute_key,
                        {"total": 0, "error": 0, "warning": 0, "info": 0},
                    )
                    tb["total"] += 1
                    if entry.level in ("ERROR", "CRITICAL"):
                        tb["error"] += 1
                    elif entry.level == "WARNING":
                        tb["warning"] += 1
                    elif entry.level == "INFO":
                        tb["info"] += 1

            # Audit raw line for unredacted credentials (always redacted in evidence!)
            cred_hits = detect_credential_patterns(entry.raw_line)
            if cred_hits:
                _record_finding(
                    code="SEC_CREDENTIAL_IN_LOG",
                    category="security",
                    severity="warning",
                    title="Unredacted credential or session token detected in log file",
                    recommendations=(
                        "Rotate any password or Wi-Fi credential that appeared in plaintext log files.",
                        "Purge or restrict permissions (`chmod 600`) on historical log files containing plaintext secrets.",
                        "Use pppp-cam-bridge v0.3.0+ built-in redacting logging and PPPP_CAM_PASSWORD / PPPP_WIFI_PASSWORD env vars.",
                    ),
                    entry=entry,
                    note=f"Matched pattern(s): {', '.join(cred_hits)} (redacted in excerpt)",
                )

            msg = entry.message

            # Lifecycle observations
            m_disc = _DISCOVERED_RE.search(msg)
            if m_disc:
                sessions_discovered += 1
                uid = m_disc.group("uid")
                observed_cameras.add(_mask_uids(uid) if redact_uids else uid)
                if m_disc.group("proto"):
                    observed_protocols.add(m_disc.group("proto").lower())
            if _LOGIN_OK_RE.search(msg):
                logins_succeeded += 1
            if _SESSION_CLOSED_RE.search(msg):
                sessions_closed_by_camera += 1
            if _RECORDING_STARTED_RE.search(msg):
                recordings_started += 1

            # Rule matching
            matched_rule = False
            for rule in _RULES:
                code_match = bool(entry.error_code and entry.error_code in rule.error_codes)
                text_match = bool(rule.pattern.search(msg))
                if code_match or text_match:
                    _record_finding(
                        code=rule.code,
                        category=rule.category,
                        severity=rule.severity,
                        title=rule.title,
                        recommendations=rule.recommendations,
                        entry=entry,
                    )
                    matched_rule = True
                    if rule.stop_further:
                        break

            # Capture unrecognized ERROR / CRITICAL lines honestly as generic operational errors
            if not matched_rule and entry.parsed and entry.level in ("ERROR", "CRITICAL"):
                _record_finding(
                    code="LOG_UNCLASSIFIED_ERROR",
                    category="general",
                    severity="critical" if entry.level == "CRITICAL" else "error",
                    title=f"Unclassified {entry.level} log entry",
                    recommendations=(
                        "Inspect the referenced log line(s) in full context and run with `-v --log-format json` to capture structured details.",
                    ),
                    entry=entry,
                )

    # Derived pattern: reconnect flapping (strictly backed by observed counts)
    disconnect_events = (
        buckets.get("PROTO_KEEPALIVE_TIMEOUT", {}).get("count", 0)
        + buckets.get("PROTO_SESSION_ERROR", {}).get("count", 0)
        + sessions_closed_by_camera
    )
    if sessions_discovered >= 3 and disconnect_events >= 3:
        buckets["SESSION_FLAPPING"] = {
            "code": "SESSION_FLAPPING",
            "category": "network",
            "severity": "warning",
            "title": "Frequent camera disconnect/reconnect cycle detected",
            "count": disconnect_events,
            "first_seen": first_ts,
            "last_seen": last_ts,
            "sample_evidence": [
                {
                    "source": source_names[0] if source_names else "<stream>",
                    "line": None,
                    "timestamp": last_ts,
                    "level": "WARNING",
                    "excerpt": (
                        f"Observed {sessions_discovered} session discoveries and "
                        f"{disconnect_events} disconnect/timeout events in analyzed logs."
                    ),
                }
            ],
            "recommendations": [
                "Check Wi-Fi link quality, channel congestion, and adapter power-management settings.",
                "Ensure only one PPPP client/app is connected to the camera at a time.",
                "Verify camera power supply stability (brownouts often trigger periodic camera reboots).",
            ],
        }

    findings = [
        DiagnosticFinding(
            code=b["code"],
            category=b["category"],
            severity=b["severity"],
            title=b["title"],
            count=b["count"],
            first_seen=b["first_seen"],
            last_seen=b["last_seen"],
            sample_evidence=b["sample_evidence"],
            recommendations=b["recommendations"],
        )
        for b in buckets.values()
    ]
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), -f.count, f.code))

    # Deduplicated prioritized recommendations
    recs: list[str] = []
    seen_recs: set[str] = set()
    for f in findings:
        for r in f.recommendations:
            if r not in seen_recs:
                seen_recs.add(r)
                recs.append(r)

    # Incorporate offline config validation errors if supplied
    config_has_errors = bool(config_validation and not config_validation.get("valid", True))
    if config_has_errors and config_validation:
        for err in config_validation.get("errors", []):
            rem = err.get("remediation")
            if rem and rem not in seen_recs:
                seen_recs.add(rem)
                recs.append(rem)

    # Transparent health status determination
    if non_empty_lines == 0 and config_validation is None:
        health_status = "no_data"
        status_reason = "No non-empty log lines were present in the supplied input."
    elif non_empty_lines == 0 and config_validation is not None:
        health_status = "unhealthy" if config_has_errors else "healthy"
        status_reason = (
            "Offline configuration validation found errors."
            if config_has_errors
            else "Offline configuration validation passed (no log lines supplied)."
        )
    elif parsed_lines == 0 and not findings:
        health_status = "insufficient_data"
        status_reason = (
            f"Read {non_empty_lines} line(s), none matched recognized pppp-cam-bridge log formats "
            "or known error signatures."
        )
    elif (
        config_has_errors
        or any(f.severity in ("critical", "error") for f in findings)
        or (level_counts["ERROR"] + level_counts["CRITICAL"]) > 0
    ):
        health_status = "unhealthy"
        err_codes = [f.code for f in findings if f.severity in ("critical", "error")]
        status_reason = (
            f"Observed error-level diagnostic issue(s): {', '.join(err_codes)}"
            if err_codes
            else "Observed ERROR/CRITICAL log entries or configuration validation errors."
        )
    elif any(f.severity == "warning" for f in findings) or level_counts["WARNING"] > 0:
        health_status = "degraded"
        warn_codes = [f.code for f in findings if f.severity == "warning"]
        status_reason = (
            f"Observed warning-level issue(s): {', '.join(warn_codes)}"
            if warn_codes
            else f"Observed {level_counts['WARNING']} WARNING log entry(ies)."
        )
    else:
        health_status = "healthy"
        status_reason = f"Parsed {parsed_lines} log line(s) with no warnings or errors observed."

    duration_s: float | None = None
    if first_dt is not None and last_dt is not None:
        duration_s = round(max(0.0, (last_dt - first_dt).total_seconds()), 3)

    if source_names and config_validation is not None:
        report_mode = "offline_log_and_config_analysis"
    elif config_validation is not None:
        report_mode = "offline_config_validation"
    else:
        report_mode = "offline_log_analysis"

    timeline_list = [
        {"minute": minute_key, **counts}
        for minute_key, counts in sorted(timeline_buckets.items())[-60:]
    ]

    return DiagnosticReport(
        schema_version=REPORT_SCHEMA_VERSION,
        generated_at=datetime.datetime.now(tz=datetime.timezone.utc).isoformat(timespec="seconds"),
        mode=report_mode,
        sources=source_names,
        health_status=health_status,
        status_reason=status_reason,
        time_window={
            "first_timestamp": first_ts,
            "last_timestamp": last_ts,
            "duration_seconds": duration_s,
        },
        summary={
            "total_lines": total_lines,
            "non_empty_lines": non_empty_lines,
            "parsed_lines": parsed_lines,
            "unparsed_lines": unparsed_lines,
            "formats_detected": dict(formats_seen),
            "level_counts": level_counts,
            "component_counts": dict(component_counts),
            "finding_count": len(findings),
        },
        lifecycle={
            "sessions_discovered": sessions_discovered,
            "logins_succeeded": logins_succeeded,
            "sessions_closed_by_camera": sessions_closed_by_camera,
            "recordings_started": recordings_started,
            "observed_protocols": sorted(observed_protocols),
            "observed_cameras": sorted(observed_cameras),
        },
        timeline=timeline_list,
        findings=findings,
        recommendations=recs,
        config_validation=redact_mapping(config_validation) if config_validation is not None else None,
    )


def build_runtime_diagnostics(
    client_info: dict[str, Any],
    recent_errors: list[dict[str, Any]],
    recording_status: dict[str, Any] | None = None,
    storage_stats: dict[str, Any] | None = None,
    *,
    redact_uids: bool = False,
) -> dict[str, Any]:
    """Build a strictly factual runtime diagnostic snapshot from an active authenticated session."""
    connected = bool(client_info.get("connected"))
    logged_in = bool(client_info.get("logged_in"))
    streaming = bool(client_info.get("streaming"))
    total_frames = int(client_info.get("total_frames") or 0)
    last_error = client_info.get("last_error")
    protocol = str(client_info.get("protocol") or "unknown")
    telemetry = client_info.get("telemetry") if isinstance(client_info.get("telemetry"), dict) else {}

    issues: list[dict[str, Any]] = []
    recommendations: list[str] = []

    def _add_rec(text: str) -> None:
        if text not in recommendations:
            recommendations.append(text)

    if not connected:
        issues.append(
            {
                "code": "SESSION_DISCONNECTED",
                "severity": "error" if last_error else "warning",
                "message": redact_text(str(last_error)) if last_error else "Camera session is not connected yet.",
            }
        )
        _add_rec("Verify camera power, interface binding, and UDP 32108 reachability (CAP_NET_RAW if behind ufw/nftables).")
    elif not logged_in:
        issues.append(
            {
                "code": "AUTH_NOT_COMPLETED",
                "severity": "error",
                "message": "Session is connected but authenticated login has not succeeded.",
            }
        )
        _add_rec("Verify camera username/password (prefer PPPP_CAM_PASSWORD) and protocol mode (binary vs json).")
    elif streaming and total_frames == 0:
        issues.append(
            {
                "code": "VIDEO_NO_FRAMES_YET",
                "severity": "warning",
                "message": "Video stream started but no complete JPEG frames have been reassembled yet.",
            }
        )
        _add_rec("Wait a few seconds or check Wi-Fi signal quality if frames do not arrive.")

    dropped = int(telemetry.get("dropped_frames") or 0)
    if total_frames > 0 and dropped > 0 and (dropped / max(total_frames + dropped, 1)) >= 0.15:
        issues.append(
            {
                "code": "VIDEO_HIGH_FRAME_DROP",
                "severity": "warning",
                "message": f"Observed {dropped} incomplete/dropped video frame(s) out of {total_frames + dropped} total.",
            }
        )
        _add_rec("Reduce resolution (e.g. VGA) or improve 2.4 GHz Wi-Fi signal strength to lower UDP packet loss.")

    if storage_stats and storage_stats.get("disk_total_bytes", 0) > 0:
        free_mb = storage_stats.get("disk_free_bytes", 0) / (1024 * 1024)
        if free_mb < 250:
            issues.append(
                {
                    "code": "STORAGE_LOW_DISK",
                    "severity": "warning",
                    "message": f"Low disk space in media directory ({free_mb:.0f} MiB free).",
                }
            )
            _add_rec("Delete old recordings/snapshots or configure --max-recordings / --max-snapshots retention limits.")

    if recording_status and not recording_status.get("ffmpeg_available"):
        issues.append(
            {
                "code": "MEDIA_FFMPEG_UNAVAILABLE",
                "severity": "info",
                "message": "ffmpeg is not installed; local recordings use raw .mjpeg format.",
            }
        )
        _add_rec("Install `ffmpeg` to enable H.264 MP4 recording.")

    if recording_status and recording_status.get("last_error"):
        issues.append(
            {
                "code": "MEDIA_RECORDING_ERROR",
                "severity": "error",
                "message": redact_text(str(recording_status["last_error"])),
            }
        )
        _add_rec("Check disk space, write permissions in media_dir, and ffmpeg codec availability.")

    for err in recent_errors:
        rem = err.get("remediation")
        if rem:
            _add_rec(str(rem))

    if any(i["severity"] == "error" for i in issues):
        health = "unhealthy"
    elif any(i["severity"] == "warning" for i in issues):
        health = "degraded"
    elif connected and logged_in:
        health = "healthy"
    else:
        health = "degraded"

    cam_uid = (client_info.get("camera") or {}).get("uid_dashed")
    if cam_uid and redact_uids:
        cam_uid = _mask_uids(str(cam_uid))

    safe_errors = redact_mapping(recent_errors)
    if redact_uids:
        safe_errors = json.loads(_mask_uids(json.dumps(safe_errors)))

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(timespec="seconds"),
        "mode": "authenticated_runtime_snapshot",
        "health_status": health,
        "session": {
            "connected": connected,
            "logged_in": logged_in,
            "streaming": streaming,
            "protocol": protocol,
            "encryption": client_info.get("encryption", "none"),
            "fps": client_info.get("fps", 0.0),
            "bitrate_kbps": telemetry.get("bitrate_kbps", 0.0),
            "total_frames": total_frames,
            "dropped_frames": dropped,
            "corrupt_frames": int(telemetry.get("corrupt_frames") or 0),
            "rx_packets": int(telemetry.get("rx_packets") or 0),
            "tx_packets": int(telemetry.get("tx_packets") or 0),
            "rx_bytes": int(telemetry.get("rx_bytes") or 0),
            "reconnect_count": int(telemetry.get("reconnect_count") or 0),
            "total_audio_bytes": client_info.get("total_audio_bytes", 0),
            "audio_streaming": bool(client_info.get("audio_streaming")),
            "active_stream_clients": int(telemetry.get("active_stream_clients") or 0),
            "active_audio_clients": int(telemetry.get("active_audio_clients") or 0),
            "iface": client_info.get("iface"),
            "camera_uid": cam_uid,
        },
        "recording": redact_mapping(recording_status) if recording_status else None,
        "storage": redact_mapping(storage_stats) if storage_stats else None,
        "issues": issues,
        "recent_errors": safe_errors,
        "recommendations": recommendations,
    }


def format_prometheus_metrics(
    client_info: dict[str, Any],
    recording_status: dict[str, Any] | None = None,
    storage_stats: dict[str, Any] | None = None,
) -> str:
    """Format strictly observed runtime metrics in Prometheus / OpenMetrics text exposition format."""
    telemetry = client_info.get("telemetry") if isinstance(client_info.get("telemetry"), dict) else {}
    protocol = str(client_info.get("protocol") or "unknown").replace('"', "")
    encryption = str(client_info.get("encryption") or "none").replace('"', "")
    lines = [
        "# HELP pppp_cam_build_info PPPP Cam Bridge version and protocol metadata.",
        "# TYPE pppp_cam_build_info gauge",
        f'pppp_cam_build_info{{version="{__version__}",protocol="{protocol}",encryption="{encryption}"}} 1',
        "# HELP pppp_cam_connected Whether the PPPP UDP session is currently connected (1 or 0).",
        "# TYPE pppp_cam_connected gauge",
        f"pppp_cam_connected {1 if client_info.get('connected') else 0}",
        "# HELP pppp_cam_logged_in Whether authenticated camera login has succeeded (1 or 0).",
        "# TYPE pppp_cam_logged_in gauge",
        f"pppp_cam_logged_in {1 if client_info.get('logged_in') else 0}",
        "# HELP pppp_cam_streaming Whether live video streaming is active (1 or 0).",
        "# TYPE pppp_cam_streaming gauge",
        f"pppp_cam_streaming {1 if client_info.get('streaming') else 0}",
        "# HELP pppp_cam_fps Observed video frame rate in frames per second.",
        "# TYPE pppp_cam_fps gauge",
        f"pppp_cam_fps {float(client_info.get('fps') or 0.0):.2f}",
        "# HELP pppp_cam_bitrate_kbps Observed inbound PPPP throughput in kilobits per second.",
        "# TYPE pppp_cam_bitrate_kbps gauge",
        f"pppp_cam_bitrate_kbps {float(telemetry.get('bitrate_kbps') or 0.0):.2f}",
        "# HELP pppp_cam_motion_score Current frame-delta motion activity score (0-100).",
        "# TYPE pppp_cam_motion_score gauge",
        f"pppp_cam_motion_score {float(client_info.get('motion_score') or 0.0):.2f}",
        "# HELP pppp_cam_frames_total Total complete JPEG frames assembled.",
        "# TYPE pppp_cam_frames_total counter",
        f"pppp_cam_frames_total {int(client_info.get('total_frames') or 0)}",
        "# HELP pppp_cam_frames_dropped_total Total incomplete video frames dropped.",
        "# TYPE pppp_cam_frames_dropped_total counter",
        f"pppp_cam_frames_dropped_total {int(telemetry.get('dropped_frames') or 0)}",
        "# HELP pppp_cam_frames_corrupt_total Total assembled frames failing JPEG validation.",
        "# TYPE pppp_cam_frames_corrupt_total counter",
        f"pppp_cam_frames_corrupt_total {int(telemetry.get('corrupt_frames') or 0)}",
        "# HELP pppp_cam_packets_rx_total Total PPPP UDP packets received.",
        "# TYPE pppp_cam_packets_rx_total counter",
        f"pppp_cam_packets_rx_total {int(telemetry.get('rx_packets') or 0)}",
        "# HELP pppp_cam_packets_tx_total Total PPPP UDP packets transmitted.",
        "# TYPE pppp_cam_packets_tx_total counter",
        f"pppp_cam_packets_tx_total {int(telemetry.get('tx_packets') or 0)}",
        "# HELP pppp_cam_bytes_rx_total Total PPPP UDP payload bytes received.",
        "# TYPE pppp_cam_bytes_rx_total counter",
        f"pppp_cam_bytes_rx_total {int(telemetry.get('rx_bytes') or 0)}",
        "# HELP pppp_cam_audio_bytes_total Total decoded PCM audio bytes received.",
        "# TYPE pppp_cam_audio_bytes_total counter",
        f"pppp_cam_audio_bytes_total {int(client_info.get('total_audio_bytes') or 0)}",
        "# HELP pppp_cam_reconnects_total Total PPPP session reconnection attempts.",
        "# TYPE pppp_cam_reconnects_total counter",
        f"pppp_cam_reconnects_total {int(telemetry.get('reconnect_count') or 0)}",
        "# HELP pppp_cam_stream_clients Active MJPEG HTTP viewer connections.",
        "# TYPE pppp_cam_stream_clients gauge",
        f"pppp_cam_stream_clients {int(telemetry.get('active_stream_clients') or 0)}",
        "# HELP pppp_cam_audio_clients Active WAV audio HTTP listener connections.",
        "# TYPE pppp_cam_audio_clients gauge",
        f"pppp_cam_audio_clients {int(telemetry.get('active_audio_clients') or 0)}",
    ]
    if recording_status is not None:
        lines.extend(
            [
                "# HELP pppp_cam_recording_active Whether local video recording is active (1 or 0).",
                "# TYPE pppp_cam_recording_active gauge",
                f"pppp_cam_recording_active {1 if recording_status.get('recording') else 0}",
            ]
        )
    if storage_stats is not None:
        lines.extend(
            [
                "# HELP pppp_cam_storage_free_bytes Free disk bytes on the media directory filesystem.",
                "# TYPE pppp_cam_storage_free_bytes gauge",
                f"pppp_cam_storage_free_bytes {int(storage_stats.get('disk_free_bytes') or 0)}",
                "# HELP pppp_cam_snapshots_stored Number of saved snapshots on disk.",
                "# TYPE pppp_cam_snapshots_stored gauge",
                f"pppp_cam_snapshots_stored {int(storage_stats.get('snapshot_count') or 0)}",
                "# HELP pppp_cam_recordings_stored Number of saved recordings on disk.",
                "# TYPE pppp_cam_recordings_stored gauge",
                f"pppp_cam_recordings_stored {int(storage_stats.get('recording_count') or 0)}",
            ]
        )
    return "\n".join(lines) + "\n"


def format_report_json(report: DiagnosticReport, *, indent: int = 2) -> str:
    """Serialize a DiagnosticReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def format_report_text(report: DiagnosticReport) -> str:
    """Render a DiagnosticReport as a clear, scannable human-readable report."""
    lines: list[str] = []
    lines.append(f"PPPP Cam Bridge Diagnostic Report (v{__version__}, schema {report.schema_version})")
    lines.append("=" * 72)
    lines.append(f"Mode          : {report.mode}")
    lines.append(f"Health Status : {report.health_status.upper()}")
    lines.append(f"Reason        : {report.status_reason}")
    lines.append(f"Sources       : {', '.join(report.sources) if report.sources else '(none)'}")

    tw = report.time_window
    if tw.get("first_timestamp") or tw.get("last_timestamp"):
        dur = f" ({tw['duration_seconds']}s)" if tw.get("duration_seconds") is not None else ""
        lines.append(f"Time Window   : {tw.get('first_timestamp') or '?'} -> {tw.get('last_timestamp') or '?'}{dur}")
    else:
        lines.append("Time Window   : (no timestamps observed)")

    s = report.summary
    lv = s["level_counts"]
    lines.append("")
    lines.append("Log Summary")
    lines.append("-" * 72)
    lines.append(
        f"Lines         : total={s['total_lines']} non_empty={s['non_empty_lines']} "
        f"parsed={s['parsed_lines']} unparsed={s['unparsed_lines']}"
    )
    lines.append(
        f"Levels        : CRITICAL={lv['CRITICAL']} ERROR={lv['ERROR']} "
        f"WARNING={lv['WARNING']} INFO={lv['INFO']} DEBUG={lv['DEBUG']}"
    )
    if s.get("component_counts"):
        comps = ", ".join(f"{k}={v}" for k, v in sorted(s["component_counts"].items()))
        lines.append(f"Components    : {comps}")

    lc = report.lifecycle
    lines.append("")
    lines.append("Observed Lifecycle")
    lines.append("-" * 72)
    lines.append(
        f"Sessions      : discovered={lc['sessions_discovered']} "
        f"logins_ok={lc['logins_succeeded']} "
        f"camera_closed={lc['sessions_closed_by_camera']} "
        f"recordings_started={lc['recordings_started']}"
    )
    if lc.get("observed_protocols"):
        lines.append(f"Protocols     : {', '.join(lc['observed_protocols'])}")
    if lc.get("observed_cameras"):
        lines.append(f"Cameras       : {', '.join(lc['observed_cameras'])}")

    if report.config_validation is not None:
        cv = report.config_validation
        lines.append("")
        lines.append("Configuration Validation")
        lines.append("-" * 72)
        lines.append(f"Valid         : {'YES' if cv.get('valid') else 'NO'}")
        for err in cv.get("errors", []):
            lines.append(f"  - [{err.get('code', 'CFG_INVALID')}] {err.get('message', '')}")

    lines.append("")
    lines.append(f"Findings ({len(report.findings)})")
    lines.append("-" * 72)
    if not report.findings:
        lines.append("No diagnostic issues detected in the supplied logs.")
    else:
        for f in report.findings:
            span = ""
            if f.first_seen and f.last_seen and f.first_seen != f.last_seen:
                span = f" | {f.first_seen} .. {f.last_seen}"
            elif f.first_seen:
                span = f" | {f.first_seen}"
            lines.append(f"[{f.severity.upper()}] {f.code} ({f.category}) x{f.count} — {f.title}{span}")
            for ev in f.sample_evidence[:3]:
                loc = f"{ev['source']}:{ev['line']}" if ev.get("line") is not None else str(ev["source"])
                lines.append(f"    evidence ({loc}): {ev['excerpt']}")
                if ev.get("note"):
                    lines.append(f"      note: {ev['note']}")

    if report.recommendations:
        lines.append("")
        lines.append("Troubleshooting Recommendations")
        lines.append("-" * 72)
        for idx, rec in enumerate(report.recommendations, start=1):
            lines.append(f"{idx}. {rec}")

    return "\n".join(lines)
