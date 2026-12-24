"""Centralized configuration validation and safe environment credential resolution."""

from __future__ import annotations

import ipaddress
import math
import os
import re
from typing import Any

from .errors import ConfigValidationError
from .protocol import VIDEO_PARAM_IDS, VIDEO_RESOLUTIONS, VIDEO_ROTATIONS

ENV_CAM_PASSWORD = "PPPP_CAM_PASSWORD"
ENV_WIFI_PASSWORD = "PPPP_WIFI_PASSWORD"
ENV_API_TOKEN = "PPPP_API_TOKEN"

VALID_PROTOCOLS: frozenset[str] = frozenset({"auto", "binary", "json"})
VALID_AUDIO_CODECS: frozenset[str] = frozenset({"alaw", "ulaw"})
VALID_LOG_FORMATS: frozenset[str] = frozenset({"text", "json"})

_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_BSSID_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

VIDEO_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "brightness": (0, 255),
    "contrast": (0, 255),
    "saturation": (0, 255),
    "sharpness": (0, 255),
    "framerate": (1, 60),
    "bitrate": (1, 20000),
    "ircut": (0, 2),
    "osd": (0, 1),
    "movedetection": (0, 100),
    "mode": (0, 10),
}


def validate_iface_name(iface: str | None, *, allow_empty: bool = False) -> str:
    """Validate a Linux network interface name (IFNAMSIZ <= 15, no path traversal or newlines)."""
    raw = (iface or "").strip()
    if not raw:
        if allow_empty:
            return ""
        raise ConfigValidationError(
            "Network interface name cannot be empty.",
            code="CFG_INVALID_IFACE",
            remediation="Provide a valid Linux network interface name (1-15 alphanumeric, '_', '-', or '.' characters).",
            details={"field": "iface"},
        )
    if raw in (".", "..") or ".." in raw or "/" in raw or "\\" in raw or not _IFACE_NAME_RE.match(raw):
        raise ConfigValidationError(
            f"Invalid network interface name: {iface!r} (expected 1-15 chars matching [A-Za-z0-9_.-], no '..' or slashes).",
            code="CFG_INVALID_IFACE",
            remediation="Use a valid Linux interface name such as 'wlan_cam' or 'wlp2s0'.",
            details={"field": "iface", "value": iface},
        )
    return raw


def validate_camera_ip(camera_ip: str | None, *, allow_auto: bool = True) -> str:
    """Validate camera target IPv4 address (or 'auto' when enabled)."""
    raw = (camera_ip or "").strip()
    if not raw:
        if allow_auto:
            return "auto"
        raise ConfigValidationError(
            "Camera IP address cannot be empty.",
            code="CFG_INVALID_CAMERA_IP",
            remediation="Pass an IPv4 address (e.g. 192.168.1.50) or 'auto'.",
            details={"field": "camera_ip"},
        )
    if allow_auto and raw.lower() == "auto":
        return "auto"
    try:
        ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ConfigValidationError(
            f"Invalid camera IPv4 address: {camera_ip!r}.",
            code="CFG_INVALID_CAMERA_IP",
            remediation="Provide a valid IPv4 address (e.g. 192.168.238.1) or 'auto'.",
            details={"field": "camera_ip", "value": camera_ip},
        ) from exc
    return raw


def validate_host(host: str) -> str:
    """Validate HTTP bind host (IPv4, IPv6, or RFC-1123 hostname)."""
    raw = (host or "").strip()
    if not raw:
        raise ConfigValidationError(
            "Listen host cannot be empty.",
            code="CFG_INVALID_HOST",
            remediation="Use '127.0.0.1' (default local-only) or '0.0.0.0' for LAN access.",
            details={"field": "host"},
        )
    try:
        ipaddress.ip_address(raw)
        return raw
    except ValueError:
        pass
    if len(raw) <= 253 and _HOSTNAME_RE.match(raw):
        return raw
    raise ConfigValidationError(
        f"Invalid listen host: {host!r}.",
        code="CFG_INVALID_HOST",
        remediation="Provide a valid IP address (e.g. 127.0.0.1) or hostname.",
        details={"field": "host", "value": host},
    )


def validate_port(port: Any) -> int:
    """Validate TCP listen port in 1..65535."""
    if isinstance(port, bool):
        raise ConfigValidationError(
            f"Invalid TCP port: {port!r}.",
            code="CFG_INVALID_PORT",
            remediation="Choose a TCP port between 1 and 65535 (default: 4000).",
            details={"field": "port"},
        )
    try:
        num = int(port)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Invalid TCP port: {port!r}.",
            code="CFG_INVALID_PORT",
            remediation="Choose an integer TCP port between 1 and 65535 (default: 4000).",
            details={"field": "port", "value": str(port)},
        ) from exc
    if not (1 <= num <= 65535):
        raise ConfigValidationError(
            f"TCP port out of range: {num} (must be between 1 and 65535).",
            code="CFG_INVALID_PORT",
            remediation="Choose a TCP port between 1 and 65535 (default: 4000).",
            details={"field": "port", "value": num},
        )
    return num


def validate_positive_float(
    value: Any,
    name: str,
    *,
    min_value: float = 0.05,
    max_value: float | None = None,
) -> float:
    """Validate a finite numeric parameter within [min_value, max_value]."""
    if isinstance(value, bool):
        raise ConfigValidationError(
            f"Parameter {name!r} must be a number, not boolean.",
            code="CFG_INVALID_NUMBER",
            details={"field": name},
        )
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Parameter {name!r} must be a finite number, got {value!r}.",
            code="CFG_INVALID_NUMBER",
            details={"field": name, "value": str(value)},
        ) from exc
    if not math.isfinite(num):
        raise ConfigValidationError(
            f"Parameter {name!r} must be finite (got {value!r}).",
            code="CFG_INVALID_NUMBER",
            details={"field": name},
        )
    if num < min_value or (max_value is not None and num > max_value):
        hi = f"..{max_value}" if max_value is not None else "+"
        raise ConfigValidationError(
            f"Parameter {name!r} out of range: {num} (expected {min_value}{hi}).",
            code="CFG_OUT_OF_RANGE",
            details={"field": name, "value": num, "min": min_value, "max": max_value},
        )
    return num


def validate_protocol(protocol: str) -> str:
    key = (protocol or "").strip().lower()
    if key not in VALID_PROTOCOLS:
        raise ConfigValidationError(
            f"Invalid protocol {protocol!r} (choose from: {', '.join(sorted(VALID_PROTOCOLS))}).",
            code="CFG_INVALID_PROTOCOL",
            details={"field": "protocol", "value": protocol},
        )
    return key


def validate_resolution(resolution: str) -> str:
    key = (resolution or "").strip().lower()
    if key not in VIDEO_RESOLUTIONS:
        raise ConfigValidationError(
            f"Invalid resolution {resolution!r} (choose from: {', '.join(VIDEO_RESOLUTIONS)}).",
            code="CFG_INVALID_RESOLUTION",
            details={"field": "resolution", "value": resolution},
        )
    return key


def validate_audio_codec(codec: str) -> str:
    key = (codec or "").strip().lower()
    if key not in VALID_AUDIO_CODECS:
        raise ConfigValidationError(
            f"Invalid audio codec {codec!r} (choose from: alaw, ulaw).",
            code="CFG_INVALID_AUDIO_CODEC",
            details={"field": "audio_codec", "value": codec},
        )
    return key


def validate_wifi_channel(channel: Any) -> int:
    if isinstance(channel, bool):
        raise ConfigValidationError(
            "Wi-Fi channel must be an integer between 0 and 14.",
            code="CFG_INVALID_CHANNEL",
            details={"field": "channel"},
        )
    try:
        ch = int(channel)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Invalid Wi-Fi channel {channel!r} (expected integer 0..14).",
            code="CFG_INVALID_CHANNEL",
            details={"field": "channel", "value": str(channel)},
        ) from exc
    if not (0 <= ch <= 14):
        raise ConfigValidationError(
            f"Wi-Fi channel out of range: {ch} (expected 0 for auto, or 1..14 for 2.4 GHz).",
            code="CFG_INVALID_CHANNEL",
            details={"field": "channel", "value": ch},
        )
    return ch


def validate_wifi_credentials(ssid: str, password: str) -> tuple[str, str]:
    """Validate 2.4 GHz Wi-Fi provisioning SSID and password lengths without echoing secrets."""
    clean_ssid = (ssid or "").strip()
    if not clean_ssid:
        raise ConfigValidationError(
            "Target Wi-Fi SSID cannot be empty.",
            code="CFG_INVALID_SSID",
            details={"field": "ssid"},
        )
    if "\x00" in clean_ssid or "\x00" in password:
        raise ConfigValidationError(
            "Wi-Fi SSID and password must not contain NUL bytes.",
            code="CFG_INVALID_WIFI_CRED",
            details={"field": "ssid"},
        )
    ssid_bytes = len(clean_ssid.encode("utf-8"))
    if ssid_bytes > 31:
        raise ConfigValidationError(
            f"Wi-Fi SSID exceeds 31 UTF-8 bytes ({ssid_bytes} bytes).",
            code="CFG_SSID_TOO_LONG",
            details={"field": "ssid", "byte_length": ssid_bytes},
        )
    pwd_bytes = len(password.encode("utf-8"))
    if pwd_bytes > 127:
        raise ConfigValidationError(
            f"Wi-Fi password exceeds 127 UTF-8 bytes ({pwd_bytes} bytes).",
            code="CFG_PASSWORD_TOO_LONG",
            details={"field": "wifi_password", "byte_length": pwd_bytes},
        )
    return clean_ssid, password


def validate_bssid(bssid: str | None) -> str | None:
    if bssid is None or not str(bssid).strip():
        return None
    raw = str(bssid).strip()
    if not _BSSID_RE.match(raw):
        raise ConfigValidationError(
            f"Invalid BSSID {bssid!r} (expected format AA:BB:CC:DD:EE:FF).",
            code="CFG_INVALID_BSSID",
            details={"field": "bssid", "value": bssid},
        )
    return raw.lower()


def validate_freq_mhz(freq: Any) -> int | None:
    if freq is None:
        return None
    if isinstance(freq, bool):
        raise ConfigValidationError("Wi-Fi frequency must be an integer in MHz.", code="CFG_INVALID_FREQ")
    try:
        num = int(freq)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Invalid Wi-Fi frequency {freq!r} (expected integer MHz).",
            code="CFG_INVALID_FREQ",
            details={"field": "freq", "value": str(freq)},
        ) from exc
    if not (2400 <= num <= 7125):
        raise ConfigValidationError(
            f"Wi-Fi frequency out of range: {num} MHz (expected 2400..7125 MHz).",
            code="CFG_INVALID_FREQ",
            details={"field": "freq", "value": num},
        )
    return num


def validate_video_param(name: str, value: Any) -> int | str:
    """Validate a single camera video parameter name and value before wire encoding."""
    key = (name or "").strip().lower()
    if key not in VIDEO_PARAM_IDS:
        raise ConfigValidationError(
            f"Unknown video param: {name!r} (choose from: {', '.join(VIDEO_PARAM_IDS)}).",
            code="CFG_INVALID_VIDEO_PARAM",
            details={"field": name},
        )
    if key == "resolution":
        return validate_resolution(str(value))
    if key == "rotate":
        rot = str(value).strip().lower()
        if rot not in VIDEO_ROTATIONS:
            raise ConfigValidationError(
                f"Unknown rotation: {value!r} (choose from: {', '.join(VIDEO_ROTATIONS)}).",
                code="CFG_INVALID_ROTATE",
                details={"field": "rotate", "value": str(value)},
            )
        return rot
    if isinstance(value, bool):
        raise ConfigValidationError(
            f"Video parameter {key!r} must be an integer.",
            code="CFG_INVALID_VIDEO_PARAM",
            details={"field": key},
        )
    try:
        int_val = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Video parameter {key!r} must be an integer, got {value!r}.",
            code="CFG_INVALID_VIDEO_PARAM",
            details={"field": key, "value": str(value)},
        ) from exc
    lo, hi = VIDEO_INT_BOUNDS[key]
    if not (lo <= int_val <= hi):
        raise ConfigValidationError(
            f"Video parameter {key!r} out of range: {int_val} (expected {lo}..{hi}).",
            code="CFG_INVALID_VIDEO_PARAM",
            details={"field": key, "value": int_val, "min": lo, "max": hi},
        )
    return int_val


def resolve_secret(
    cli_value: str | None,
    env_var: str,
    *,
    required: bool = False,
    label: str = "password",
) -> tuple[str, str]:
    """Resolve a credential with precedence: explicit CLI argument > environment variable > default."""
    if cli_value:
        return cli_value, "cli"
    env_val = os.environ.get(env_var, "")
    if env_val:
        return env_val, "env"
    if required:
        raise ConfigValidationError(
            f"Missing required {label}: provide via {env_var} environment variable or CLI option.",
            code="CFG_MISSING_CREDENTIAL",
            remediation=f"Export {env_var} in your shell environment rather than passing secrets in process arguments.",
            details={"env_var": env_var, "field": label},
        )
    return "", "default"


def validate_bridge_config(params: dict[str, Any]) -> dict[str, Any]:
    """Validate a dictionary of bridge configuration parameters offline and return all errors."""
    errors: list[dict[str, Any]] = []
    checked: dict[str, Any] = {}

    validators: list[tuple[str, Any]] = [
        ("host", lambda v: validate_host(str(v))),
        ("port", validate_port),
        ("camera_ip", lambda v: validate_camera_ip(str(v), allow_auto=True)),
        ("iface", lambda v: validate_iface_name(str(v), allow_empty=True)),
        ("protocol", lambda v: validate_protocol(str(v))),
        ("resolution", lambda v: validate_resolution(str(v))),
        ("audio_codec", lambda v: validate_audio_codec(str(v))),
        ("timeout", lambda v: validate_positive_float(v, "timeout", min_value=0.1, max_value=300.0)),
        ("seconds", lambda v: validate_positive_float(v, "seconds", min_value=0.5, max_value=86400.0)),
        ("fps", lambda v: validate_positive_float(v, "fps", min_value=1.0, max_value=60.0)),
        ("channel", validate_wifi_channel),
        ("bssid", validate_bssid),
        ("freq", validate_freq_mhz),
        ("log_format", lambda v: v if str(v).lower() in VALID_LOG_FORMATS else _raise_log_fmt(v)),
    ]

    for key, fn in validators:
        if key not in params or params[key] is None:
            continue
        try:
            checked[key] = fn(params[key])
        except ConfigValidationError as exc:
            errors.append(exc.to_dict())

    return {
        "valid": len(errors) == 0,
        "checked": checked,
        "errors": errors,
    }


def _raise_log_fmt(val: Any) -> str:
    raise ConfigValidationError(
        f"Invalid log format {val!r} (choose from: text, json).",
        code="CFG_INVALID_LOG_FORMAT",
        details={"field": "log_format", "value": str(val)},
    )
