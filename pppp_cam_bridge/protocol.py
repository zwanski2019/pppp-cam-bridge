"""Stateless PPPP Binary & JSON wire protocol definitions, codecs, XOR1 transport, and parsers.

Extracted from ``pppp.py`` for modularity and testability. All public symbols
are re-exported from ``pppp_cam_bridge.pppp`` to preserve backward compatibility.
"""

from __future__ import annotations

import re
import struct
from dataclasses import asdict, dataclass
from typing import Any

from .errors import ConfigValidationError

CAM_MAGIC = 0xF1
VIDEO_MARKER = b"\x55\xaa\x15\xa8"
START_CMD = b"\x11\x0a"
JSON_START_CMD = b"\x06\x0a"
JSON_PREAMBLE = b"\x06\x0a\xa0\x80"
PASSTHROUGH_START = 0x010A

# PPPP transport packet types
PKT_LAN_SEARCH = 0x30
PKT_LAN_SEARCH_EXT = 0x32
PKT_PUNCH_PKT = 0x41
PKT_P2P_RDY = 0x42
PKT_DRW = 0xD0
PKT_DRW_ACK = 0xD1
PKT_P2P_ALIVE = 0xE0
PKT_P2P_ALIVE_ACK = 0xE1
PKT_CLOSE = 0xF0

# Binary protocol command IDs
CMD_SYSTEM_STATUS_GET = 0x1008
ACK_SYSTEM_STATUS_GET = 0x1108
CMD_SYSTEM_REBOOT = 0x1011
CMD_SYSTEM_INF_GET = 0x1012
ACK_SYSTEM_INF_GET = 0x1112
CMD_SYSTEM_USER_CHK = 0x1020
ACK_SYSTEM_USER_CHK = 0x1120
CMD_SYSTEM_DATETIME_SET = 0x1040
CMD_SYSTEM_DATETIME_GET = 0x1041
ACK_SYSTEM_DATETIME_GET = 0x1141
CMD_SD_INFO_GET = 0x2004
ACK_SD_INFO_GET = 0x2104

CMD_PEER_LIVEAUDIO_START = 0x3000
ACK_PEER_LIVEAUDIO_START = 0x3100
CMD_PEER_LIVEAUDIO_STOP = 0x3001
ACK_PEER_LIVEAUDIO_STOP = 0x3101
CMD_PEER_IRCUT_ONOFF = 0x300A
CMD_PEER_LIGHTFILL_ONOFF = 0x300B
CMD_PEER_LIVEVIDEO_START = 0x3010
ACK_PEER_LIVEVIDEO_START = 0x3110
CMD_PEER_LIVEVIDEO_STOP = 0x3011
ACK_PEER_LIVEVIDEO_STOP = 0x3111
CMD_PEER_VIDEOPARAM_SET = 0x3018
ACK_PEER_VIDEOPARAM_SET = 0x3118
CMD_PEER_VIDEOPARAM_GET = 0x3019
ACK_PEER_VIDEOPARAM_GET = 0x3119

CMD_PTZ_SET = 0x5049
CMD_PASSTHROUGH_STRING_PUT = 0x50FF

CMD_NET_WIFISETTING_SET = 0x6001
ACK_NET_WIFISETTING_SET = 0x6101
CMD_NET_WIFISETTING_GET = 0x6002
ACK_NET_WIFISETTING_GET = 0x6102
CMD_NET_WIFI_SCAN = 0x6003
ACK_NET_WIFI_SCAN = 0x6103

# Documented Binary PPPP ACK result codes (from aiopppp / SDK headers)
BINARY_ACK_STATUS_CODES: dict[int, str] = {
    0x0000: "OK",
    0x0001: "UNAUTH",
    0x0002: "NO_PRIVILEGE",
    0x0003: "INVALID_PARAM",
    0x0004: "CMD_EXECUTE_FAILED",
    0x0005: "NONE_RESULT",
    0x0006: "UNKNOWN",
    0x03E8: "ILLEGAL",
}

# JSON protocol command IDs (DGOK / DGOA / DGB / HDWiFiCamPro)
JSON_CMD_CHECK_USER = 100
JSON_CMD_GET_PARMS = 101
JSON_CMD_DEV_CONTROL = 102
JSON_CMD_STREAM = 111
JSON_CMD_GET_WIFI = 112
JSON_CMD_SCAN_WIFI = 113
JSON_CMD_SET_WIFI = 114
JSON_CMD_SET_DATETIME = 126
JSON_CMD_PTZ_CONTROL = 128
JSON_CMD_GET_RECORD_PARAM = 199
JSON_CMD_SET_WHITELIGHT = 304
JSON_CMD_GET_WHITELIGHT = 305

JSON_PTZ_VALUES: dict[str, int] = {
    "up": 0,
    "up_stop": 1,
    "down": 2,
    "down_stop": 3,
    "left": 4,
    "left_stop": 5,
    "right": 6,
    "right_stop": 7,
}

PTZ_DIRECTIONS: dict[str, int] = {
    "up": 0,
    "down": 1,
    "left": 2,
    "right": 3,
    "up_down": 4,
    "left_right": 5,
    "left_up": 6,
    "left_down": 7,
    "right_up": 8,
    "right_down": 9,
    "center": 10,
    "original": 11,
    "stop": 12,
    "pre_to": 13,
    "pre_rec": 14,
    "speed": 15,
}

PTZ_PARAM_TYPE_DIRECTION = 0
PTZ_PARAM_TYPE_PREFAB = 1
PTZ_PREFAB_SET = 0
PTZ_PREFAB_GET = 1
PTZ_PREFAB_REC = 2
PTZ_PREFAB_DEL = 4

VIDEO_RESOLUTIONS: dict[str, int] = {
    "qvga": 0,
    "vga": 1,
    "hd": 2,
    "fd": 3,
    "ud": 4,
}

VIDEO_ROTATIONS: dict[str, int] = {
    "normal": 0,
    "h": 1,
    "v": 2,
    "hv": 3,
}

VIDEO_PARAM_IDS: dict[str, int] = {
    "resolution": 1,
    "brightness": 2,
    "contrast": 3,
    "saturation": 4,
    "sharpness": 5,
    "framerate": 6,
    "bitrate": 7,
    "rotate": 8,
    "ircut": 9,
    "osd": 10,
    "movedetection": 11,
    "mode": 12,
}

JSON_PREFIXES = ("DGOK", "DGOA", "DGOB", "DGB", "DBG")

# Standard PPPP XOR1 packet transport table (used by newer DGB/A9/X5 firmwares)
XOR1_KEY_TABLE: tuple[int, ...] = (
    0x7C, 0x9C, 0xE8, 0x4A, 0x13, 0xDE, 0xDC, 0xB2, 0x2F, 0x21, 0x23, 0xE4, 0x30, 0x7B, 0x3D, 0x8C,
    0xBC, 0x0B, 0x27, 0x0C, 0x3C, 0xF7, 0x9A, 0xE7, 0x08, 0x71, 0x96, 0x00, 0x97, 0x85, 0xEF, 0xC1,
    0x1F, 0xC4, 0xDB, 0xA1, 0xC2, 0xEB, 0xD9, 0x01, 0xFA, 0xBA, 0x3B, 0x05, 0xB8, 0x15, 0x87, 0x83,
    0x28, 0x72, 0xD1, 0x8B, 0x5A, 0xD6, 0xDA, 0x93, 0x58, 0xFE, 0xAA, 0xCC, 0x6E, 0x1B, 0xF0, 0xA3,
    0x88, 0xAB, 0x43, 0xC0, 0x0D, 0xB5, 0x45, 0x38, 0x4F, 0x50, 0x22, 0x66, 0x20, 0x7F, 0x07, 0x5B,
    0x14, 0x98, 0x1D, 0x9B, 0xA7, 0x2A, 0xB9, 0xA8, 0xCB, 0xF1, 0xFC, 0x49, 0x47, 0x06, 0x3E, 0xB1,
    0x0E, 0x04, 0x3A, 0x94, 0x5E, 0xEE, 0x54, 0x11, 0x34, 0xDD, 0x4D, 0xF9, 0xEC, 0xC7, 0xC9, 0xE3,
    0x78, 0x1A, 0x6F, 0x70, 0x6B, 0xA4, 0xBD, 0xA9, 0x5D, 0xD5, 0xF8, 0xE5, 0xBB, 0x26, 0xAF, 0x42,
    0x37, 0xD8, 0xE1, 0x02, 0x0A, 0xAE, 0x5F, 0x1C, 0xC5, 0x73, 0x09, 0x4E, 0x69, 0x24, 0x90, 0x6D,
    0x12, 0xB3, 0x19, 0xAD, 0x74, 0x8A, 0x29, 0x40, 0xF5, 0x2D, 0xBE, 0xA5, 0x59, 0xE0, 0xF4, 0x79,
    0xD2, 0x4B, 0xCE, 0x89, 0x82, 0x48, 0x84, 0x25, 0xC6, 0x91, 0x2B, 0xA2, 0xFB, 0x8F, 0xE9, 0xA6,
    0xB0, 0x9E, 0x3F, 0x65, 0xF6, 0x03, 0x31, 0x2E, 0xAC, 0x0F, 0x95, 0x2C, 0x5C, 0xED, 0x39, 0xB7,
    0x33, 0x6C, 0x56, 0x7E, 0xB4, 0xA0, 0xFD, 0x7A, 0x81, 0x53, 0x51, 0x86, 0x8D, 0x9F, 0x77, 0xFF,
    0x6A, 0x80, 0xDF, 0xE2, 0xBF, 0x10, 0xD7, 0x75, 0x64, 0x57, 0x76, 0xF3, 0x55, 0xCD, 0xD0, 0xC8,
    0x18, 0xE6, 0x36, 0x41, 0x62, 0xCF, 0x99, 0xF2, 0x32, 0x4C, 0x67, 0x60, 0x61, 0x92, 0xCA, 0xD3,
    0xEA, 0x63, 0x7D, 0x16, 0xB6, 0x8E, 0xD4, 0x68, 0x35, 0xC3, 0x52, 0x9D, 0x46, 0x44, 0x1E, 0x17,
)
XOR1_ENC_KEY: tuple[int, int, int, int] = (0x69, 0x97, 0xCC, 0x19)

_UID_SAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9_]")


def describe_binary_ack_status(code: int) -> str:
    """Return the documented symbolic name for a Binary PPPP ACK result code."""
    return BINARY_ACK_STATUS_CODES.get(code, f"CODE_{code}")


def xor1_encode(data: bytes) -> bytes:
    """Encode a PPPP UDP packet with the standard XOR1 rolling-table transport cipher."""
    prev_byte = 0
    buf = bytearray(len(data))
    key = XOR1_ENC_KEY
    table = XOR1_KEY_TABLE
    for i, b in enumerate(data):
        idx = (key[prev_byte & 0x03] + prev_byte) & 0xFF
        enc = b ^ table[idx]
        buf[i] = enc
        prev_byte = enc
    return bytes(buf)


def xor1_decode(data: bytes) -> bytes:
    """Decode a PPPP UDP packet encoded with the standard XOR1 transport cipher."""
    prev_byte = 0
    buf = bytearray(len(data))
    key = XOR1_ENC_KEY
    table = XOR1_KEY_TABLE
    for i, orig in enumerate(data):
        idx = (key[prev_byte & 0x03] + prev_byte) & 0xFF
        buf[i] = orig ^ table[idx]
        prev_byte = orig
    return bytes(buf)


def encode_transport_packet(packet: bytes, encryption: str = "none") -> bytes:
    """Encode an outgoing PPPP UDP packet for the negotiated transport encryption."""
    if encryption == "xor1":
        return xor1_encode(packet)
    return packet


def decode_transport_packet(data: bytes, encryption: str | None = None) -> tuple[str, bytes] | None:
    """Decode an incoming PPPP UDP packet, auto-detecting plain vs XOR1 when ``encryption`` is None."""
    if len(data) < 4:
        return None
    if encryption == "none":
        return ("none", data) if data[0] == CAM_MAGIC else None
    if encryption == "xor1":
        decoded = xor1_decode(data)
        return ("xor1", decoded) if decoded[0] == CAM_MAGIC else None
    if data[0] == CAM_MAGIC:
        return ("none", data)
    decoded = xor1_decode(data)
    if decoded[0] == CAM_MAGIC:
        return ("xor1", decoded)
    return None


def detect_camera_family(prefix: str) -> dict[str, Any]:
    """Identify protocol flavor, default credentials, and companion mobile app from UID prefix."""
    p = prefix.upper().strip()
    if p.startswith(("PTZ", "PIZ")):
        return {
            "protocol": "binary",
            "default_user": "admin",
            "default_password": "admin",
            "primary_app": "YsxLite",
            "alt_apps": ["FtyCamPro"],
            "chipset_hint": "Beken BK7252 PTZ",
        }
    if p.startswith(("FTY", "FTZ")):
        return {
            "protocol": "binary",
            "default_user": "admin",
            "default_password": "admin",
            "primary_app": "FtyCamPro",
            "alt_apps": ["YsxLite"],
            "chipset_hint": "Beken BK7252",
        }
    if p.startswith(("BAT", "TBAT")):
        return {
            "protocol": "binary",
            "default_user": "admin",
            "default_password": "admin",
            "primary_app": "YsxLite",
            "alt_apps": ["FtyCamPro"],
            "chipset_hint": "Beken A9/X5",
        }
    if p.startswith(JSON_PREFIXES):
        return {
            "protocol": "json",
            "default_user": "admin",
            "default_password": "6666",
            "primary_app": "HDWiFiCamPro",
            "alt_apps": ["LookCam", "iWFCam", "vi365"],
            "chipset_hint": "A9/X5 JSON PPPP",
        }
    if p.startswith("ACCQ"):
        return {
            "protocol": "binary",
            "default_user": "admin",
            "default_password": "admin",
            "primary_app": "365Cam / YsxLite",
            "alt_apps": ["FtyCamPro"],
            "chipset_hint": "Beken BK7252 / 365Cam",
        }
    return {
        "protocol": "binary",
        "default_user": "admin",
        "default_password": "admin",
        "primary_app": "YsxLite / FtyCamPro",
        "alt_apps": ["HDWiFiCamPro"],
        "chipset_hint": "Generic PPPP",
    }


def xq_encode(data: bytes, shift: int = 4) -> bytes:
    """Encode binary command payload using the PPPP byte-flip + rotation cipher."""
    flipped = bytes((b - 1) if (b & 1) else (b + 1) for b in data)
    if not flipped:
        return flipped
    s = shift % len(flipped)
    return flipped[s:] + flipped[:s]


def xq_decode(data: bytes, shift: int = 4) -> bytes:
    """Decode binary command payload using the PPPP byte-flip + rotation cipher."""
    flipped = bytes((b - 1) if (b & 1) else (b + 1) for b in data)
    if not flipped:
        return flipped
    s = shift % len(flipped)
    return flipped[-s:] + flipped[:-s]


def decode_uid_bytes(uid_bytes: bytes) -> tuple[str, int, str, str, str]:
    """Decode 20-byte PPPP UID payload into (prefix, serial, suffix, dashed, compact)."""
    if len(uid_bytes) < 20:
        raise ValueError(f"Expected 20-byte UID payload, got {len(uid_bytes)}")
    raw_prefix = uid_bytes[:4].rstrip(b"\x00").decode("ascii", errors="ignore")
    serial = struct.unpack(">Q", uid_bytes[4:12])[0]
    raw_suffix = uid_bytes[12:20].rstrip(b"\x00").decode("ascii", errors="ignore")
    prefix = _UID_SAFE_CHARS_RE.sub("", raw_prefix)
    suffix = _UID_SAFE_CHARS_RE.sub("", raw_suffix)
    dashed = f"{prefix}-{serial:06d}-{suffix}"
    compact = f"{prefix}{serial:06d}{suffix}"
    return prefix, serial, suffix, dashed, compact


def encode_uid_bytes(prefix: str, serial: int, suffix: str) -> bytes:
    return struct.pack(">4sQ8s", prefix.encode("ascii")[:4], int(serial), suffix.encode("ascii")[:8])


def format_timezone_offset(tz_west_seconds: int) -> str | None:
    """Format a PPPP timezone value (seconds west of UTC) into a UTC offset string."""
    if abs(tz_west_seconds) > 14 * 3600 or tz_west_seconds % 900 != 0:
        return None
    east_seconds = -tz_west_seconds
    sign = "+" if east_seconds >= 0 else "-"
    total_mins = abs(east_seconds) // 60
    hours, mins = divmod(total_mins, 60)
    if mins == 0:
        return f"UTC{sign}{hours}"
    return f"UTC{sign}{hours:02d}:{mins:02d}"


def parse_dev_status(data: bytes) -> dict[str, Any]:
    """Decode 124-byte ACK_SYSTEM_STATUS_GET payload."""
    if len(data) < 124:
        return {"raw_len": len(data)}
    (
        sw_ver,
        bat_level,
        time_zone,
        rec_nmb,
        wifi_dbm,
        power_supply,
        dev_name,
        sd_status,
        p2p_status,
        conn_type,
        rec_on_start,
        pic_on_start,
        ir_cut,
        osd_enable,
        alarm_enable,
        mode,
        dhcp,
        mac,
        ip_bytes,
        mask_bytes,
        pic_nmb,
        total_size,
        used_size,
    ) = struct.unpack("<4s5i64s10B6s4s4s3I", data[:124])

    firmware = ".".join(str(b) for b in reversed(sw_ver))
    tz_str = format_timezone_offset(time_zone)
    return {
        "firmware": firmware,
        "dev_name": dev_name.split(b"\x00", 1)[0].decode("ascii", errors="ignore"),
        "mac": mac.hex(":"),
        "ip_addr": ".".join(str(b) for b in ip_bytes),
        "netmask": ".".join(str(b) for b in mask_bytes),
        "sd_status": sd_status,
        "sessions_connected": p2p_status,
        "conn_type": conn_type,
        "ir_cut": ir_cut,
        "osd_enable": osd_enable,
        "alarm_enable": alarm_enable,
        "mode": mode,
        "dhcp": dhcp,
        "bat_level_mv": bat_level,
        "power_supply": power_supply,
        "wifi_dbm": wifi_dbm if -127 <= wifi_dbm <= -1 else None,
        "timezone": tz_str,
        "rec_count": None if rec_nmb in (-1, 0xFFFFFFFF) else rec_nmb,
        "pic_count": None if pic_nmb == 0xFFFFFFFF else pic_nmb,
        "sd_total": total_size,
        "sd_used": used_size,
    }


def parse_wifi_scan(count: int, data: bytes) -> list[dict[str, Any]]:
    """Parse 92-byte (0x5c) entries from ACK_NET_WIFI_SCAN."""
    rec_len = 0x5C
    max_items = len(data) // rec_len
    n = min(count, max_items) if count > 0 else max_items
    items: list[dict[str, Any]] = []
    for i in range(n):
        rec = data[i * rec_len : (i + 1) * rec_len]
        ssid = rec[:0x40].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        bssid = rec[0x40:0x46].hex(":")
        security, dbm0, dbm1, mode, channel = struct.unpack_from("<IiiII", rec, 0x48)
        items.append(
            {
                "ssid": ssid,
                "bssid": bssid,
                "security": security,
                "rssi": dbm0,
                "signal_alt": dbm1,
                "mode": mode,
                "channel": channel if 1 <= channel <= 14 else 0,
            }
        )
    return items


def build_wifi_provision_payload(
    ssid: str,
    password: str,
    channel: int = 0,
    auth: int = 0,
    dhcp: bool = True,
) -> bytes:
    """Build the 264-byte (0x108) ``tag_wifiParams`` payload for CMD_NET_WIFISETTING_SET."""
    if not ssid:
        raise ConfigValidationError(
            "Wi-Fi SSID cannot be empty.",
            code="CFG_INVALID_SSID",
            details={"field": "ssid"},
        )
    if not (0 <= int(channel) <= 14):
        raise ConfigValidationError(
            f"Wi-Fi channel must be 0 (auto) or 1..14, got {channel}.",
            code="CFG_INVALID_CHANNEL",
            details={"field": "channel", "value": channel},
        )
    ssid_b = ssid.encode("utf-8")
    pwd_b = password.encode("utf-8")
    if len(ssid_b) > 31:
        raise ConfigValidationError(
            f"Wi-Fi SSID exceeds 31 UTF-8 bytes ({len(ssid_b)} bytes).",
            code="CFG_SSID_TOO_LONG",
            details={"field": "ssid", "byte_length": len(ssid_b)},
        )
    if len(pwd_b) > 127:
        raise ConfigValidationError(
            f"Wi-Fi password exceeds 127 UTF-8 bytes ({len(pwd_b)} bytes).",
            code="CFG_PASSWORD_TOO_LONG",
            details={"field": "password", "byte_length": len(pwd_b)},
        )

    buf = bytearray(0x108)
    struct.pack_into("<I", buf, 0x00, 1)  # enable
    struct.pack_into("<I", buf, 0x04, 0)
    struct.pack_into("<I", buf, 0x08, 2)
    buf[0x0C] = int(channel) & 0xFF
    buf[0x10] = int(auth) & 0xFF
    buf[0x14] = 1 if dhcp else 0

    buf[0x18 : 0x18 + len(ssid_b)] = ssid_b
    buf[0x38 : 0x38 + len(pwd_b)] = pwd_b

    for off, val in (
        (0xB8, b"0.0.0.0"),
        (0xC8, b"0.255.255.255"),
        (0xD8, b"0.0.0.0"),
        (0xE8, b"0.0.0.0"),
        (0xF8, b"0.0.0.0"),
    ):
        buf[off : off + len(val)] = val
    return bytes(buf)


def build_ptz_passthrough(direction_id: int, param_type: int = PTZ_PARAM_TYPE_DIRECTION, value: int = 0) -> bytes:
    """Build ``CMD_PASSTHROUGH_STRING_PUT`` payload wrapping ``CMD_PTZ_SET``."""
    data = struct.pack(">III", param_type, direction_id, value)
    hdr = struct.pack(">4H4x", PASSTHROUGH_START, CMD_PTZ_SET & 0xFFFF, (len(data) + 4) & 0xFFFF, 0xFFFF)
    return struct.pack("<I", len(hdr) + len(data)) + hdr + data


def build_ptz_preset_passthrough(action: str, slot: int) -> bytes:
    """Build Binary PPPP PTZ preset command (``save`` or ``goto`` for slot 1..8)."""
    if not (1 <= int(slot) <= 8):
        raise ValueError(f"PTZ preset slot must be between 1 and 8, got {slot}")
    act = (action or "").strip().lower()
    if act == "save":
        return build_ptz_passthrough(PTZ_PREFAB_SET, param_type=PTZ_PARAM_TYPE_PREFAB, value=int(slot))
    if act == "goto":
        return build_ptz_passthrough(PTZ_PREFAB_REC, param_type=PTZ_PARAM_TYPE_PREFAB, value=int(slot))
    if act == "delete":
        return build_ptz_passthrough(PTZ_PREFAB_DEL, param_type=PTZ_PARAM_TYPE_PREFAB, value=int(slot))
    raise ValueError(f"Unsupported PTZ preset action: {action!r} (expected 'save', 'goto', or 'delete')")


def compute_motion_score(prev_frame: bytes | None, curr_frame: bytes) -> float:
    """Compute a fast, dependency-free 0..100 activity score between consecutive JPEG frames."""
    if not prev_frame or len(prev_frame) < 512 or len(curr_frame) < 512:
        return 0.0
    size_delta = abs(len(curr_frame) - len(prev_frame)) / max(len(prev_frame), 1)

    def _hist16(buf: bytes) -> list[int]:
        h = [0] * 16
        start = min(256, len(buf) // 6)
        end = max(start + 16, len(buf) - 64)
        step = max(1, (end - start) // 64)
        for idx in range(start, end, step):
            h[buf[idx] >> 4] += 1
        return h

    h1 = _hist16(prev_frame)
    h2 = _hist16(curr_frame)
    total = max(sum(h2), 1)
    l1 = sum(abs(a - b) for a, b in zip(h1, h2)) / (2.0 * total)
    score = min(100.0, round((size_delta * 220.0) + (l1 * 45.0), 1))
    return score


@dataclass
class DiscoveredCamera:
    ip: str
    port: int
    uid_dashed: str
    uid_compact: str
    prefix: str
    serial: int
    suffix: str
    uid_bytes: bytes
    iface: str = ""
    encryption: str = "none"

    @property
    def family(self) -> dict[str, Any]:
        return detect_camera_family(self.prefix)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("uid_bytes", None)
        d["family"] = self.family
        return d
