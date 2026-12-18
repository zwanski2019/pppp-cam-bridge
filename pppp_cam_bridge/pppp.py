"""Pure-Python PPPP Binary & JSON protocol client for budget IP cameras.

Supports:
- Binary protocol cameras: PTZA, PTZD, FTYC, BATE, TBAT (Beken BK7252 / YsxLite / FtyCamPro)
- JSON protocol cameras: DGOK, DGOA, DGB, DBG (A9 / X5 / HDWiFiCamPro)

Features:
- Firewall-safe local discovery (single and multi-camera): uses an optional brief
  ``AF_PACKET`` sniffer when ``CAP_NET_RAW`` is available so stateful firewalls
  (``ufw``/``nftables``) that drop camera replies from random high UDP ports are
  bypassed cleanly without modifying any firewall rules. Falls back to standard
  UDP discovery when unprivileged.
- Persistent background reader/keepalive thread with automatic ``DRW_ACK``,
  16-bit sequence wraparound handling, and auto-reconnect.
- Epoch-aware MJPEG frame reassembly (32-byte ``55 aa 15 a8`` header + embedded
  length + JPEG SOI/EOI validation) and frame-listener hooks for local recording.
- On-demand live 8 kHz G.711 A-law/u-law audio streaming (DRW Channel 2 and
  muxed Channel-1 stream type ``0x06``) decoded to 16-bit PCM WAV.
- PTZ control & patrol sweeps, white-light & IR toggles, full image tuning
  (resolution, flip, brightness, contrast, saturation, sharpness, framerate),
  clock sync, Wi-Fi scan, and local 264-byte Wi-Fi provisioning.
"""

from __future__ import annotations

import collections
import datetime
import json
import logging
import os
import socket
import struct
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable

from .audio import decode_g711

log = logging.getLogger("pppp_cam_bridge.pppp")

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

# JSON protocol command IDs (DGOK / DGOA / DGB / HDWiFiCamPro)
JSON_CMD_CHECK_USER = 100
JSON_CMD_GET_PARMS = 101
JSON_CMD_DEV_CONTROL = 102
JSON_CMD_STREAM = 111
JSON_CMD_GET_WIFI = 112
JSON_CMD_SCAN_WIFI = 113
JSON_CMD_SET_WIFI = 114
JSON_CMD_PTZ_CONTROL = 128
JSON_CMD_SET_WHITELIGHT = 304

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
}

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
}

JSON_PREFIXES = ("DGOK", "DGOA", "DGOB", "DGB", "DBG")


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
            "alt_apps": ["LookCam", "iWFCam"],
            "chipset_hint": "A9/X5 JSON PPPP",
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
    prefix = uid_bytes[:4].rstrip(b"\x00").decode("ascii", errors="ignore")
    serial = struct.unpack(">Q", uid_bytes[4:12])[0]
    suffix = uid_bytes[12:20].rstrip(b"\x00").decode("ascii", errors="ignore")
    dashed = f"{prefix}-{serial:06d}-{suffix}"
    compact = f"{prefix}{serial:06d}{suffix}"
    return prefix, serial, suffix, dashed, compact


def encode_uid_bytes(prefix: str, serial: int, suffix: str) -> bytes:
    return struct.pack(">4sQ8s", prefix.encode("ascii")[:4], int(serial), suffix.encode("ascii")[:8])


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
    tz_valid = abs(time_zone) <= 14 * 3600 and time_zone % 900 == 0
    tz_str = f"UTC{-time_zone // 3600:+d}" if tz_valid else None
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
    buf = bytearray(0x108)
    struct.pack_into("<I", buf, 0x00, 1)  # enable
    struct.pack_into("<I", buf, 0x04, 0)
    struct.pack_into("<I", buf, 0x08, 2)
    buf[0x0C] = channel & 0xFF
    buf[0x10] = auth & 0xFF
    buf[0x14] = 1 if dhcp else 0

    ssid_b = ssid.encode("utf-8")[:31]
    pwd_b = password.encode("utf-8")[:127]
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


def build_ptz_passthrough(direction_id: int) -> bytes:
    """Build ``CMD_PASSTHROUGH_STRING_PUT`` payload wrapping ``CMD_PTZ_SET``."""
    data = struct.pack(">III", 0, direction_id, 0)  # param_type=DIRECTION(0)
    hdr = struct.pack(">4H4x", PASSTHROUGH_START, CMD_PTZ_SET & 0xFFFF, (len(data) + 4) & 0xFFFF, 0xFFFF)
    return struct.pack("<I", len(hdr) + len(data)) + hdr + data


def compute_motion_score(prev_frame: bytes | None, curr_frame: bytes) -> float:
    """Compute a fast, dependency-free 0..100 activity score between consecutive JPEG frames.

    Combines relative compressed payload size delta (which rises sharply on scene
    changes in hardware MJPEG encoders) with a 16-bin coarse byte-distribution L1
    distance over the JPEG entropy-coded scan body.
    """
    if not prev_frame or len(prev_frame) < 512 or len(curr_frame) < 512:
        return 0.0
    size_delta = abs(len(curr_frame) - len(prev_frame)) / max(len(prev_frame), 1)

    # Sample 64 evenly spaced bytes from the interior scan data (skip headers/trailers)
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

    @property
    def family(self) -> dict[str, Any]:
        return detect_camera_family(self.prefix)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("uid_bytes", None)
        d["family"] = self.family
        return d


def _get_iface_ipv4(iface: str) -> str | None:
    import fcntl

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        res = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", iface.encode("utf-8")[:15]))
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return None
    finally:
        s.close()


def _bind_udp_socket(iface: str | None = None, local_ip: str = "0.0.0.0") -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if iface:
        try:
            sock.setsockopt(socket.SOL_SOCKET, 25, iface.encode("utf-8"))  # SO_BINDTODEVICE
        except PermissionError:
            pass
        if local_ip == "0.0.0.0":
            detected = _get_iface_ipv4(iface)
            if detected:
                local_ip = detected
    sock.bind((local_ip, 0))
    return sock


def discover_all_cameras(
    target_ip: str = "255.255.255.255",
    iface: str | None = None,
    timeout: float = 2.5,
    sock: socket.socket | None = None,
    stop_on_first: bool = False,
) -> list[DiscoveredCamera]:
    """Discover one or all PPPP cameras reachable via UDP 32108, surviving stateful firewalls."""
    own_sock = sock is None
    if sock is None:
        sock = _bind_udp_socket(iface=iface)
    my_port = sock.getsockname()[1]

    found_by_uid: dict[str, DiscoveredCamera] = {}
    found_lock = threading.Lock()
    stop_flag = threading.Event()
    sniffer_thread: threading.Thread | None = None

    def _record(ip: str, port: int, uid_raw: bytes) -> None:
        prefix, serial, suffix, dashed, compact = decode_uid_bytes(uid_raw)
        cam = DiscoveredCamera(
            ip=ip,
            port=port,
            uid_dashed=dashed,
            uid_compact=compact,
            prefix=prefix,
            serial=serial,
            suffix=suffix,
            uid_bytes=uid_raw,
            iface=iface or "",
        )
        with found_lock:
            found_by_uid[dashed] = cam
        if stop_on_first:
            stop_flag.set()

    # Use AF_PACKET when permitted so ufw/nftables dropping replies from random high ports doesn't block discovery
    if iface and os.geteuid() == 0:
        def _sniff() -> None:
            rs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            rs.bind((iface, 0))
            rs.settimeout(0.1)
            try:
                while not stop_flag.is_set():
                    try:
                        frame = rs.recv(4096)
                    except socket.timeout:
                        continue
                    if len(frame) < 42 or struct.unpack_from("!H", frame, 12)[0] != 0x0800 or frame[23] != 17:
                        continue
                    sip = socket.inet_ntoa(frame[26:30])
                    if target_ip != "255.255.255.255" and not target_ip.endswith(".255") and sip != target_ip:
                        continue
                    ihl = (frame[14] & 0x0F) * 4
                    sp, dp = struct.unpack_from("!HH", frame, 14 + ihl)
                    if dp != my_port:
                        continue
                    pl = frame[14 + ihl + 8 :]
                    if len(pl) >= 24 and pl[0] == CAM_MAGIC and pl[1] == PKT_PUNCH_PKT:
                        _record(sip, sp, pl[4:24])
            finally:
                rs.close()

        sniffer_thread = threading.Thread(target=_sniff, daemon=True)
        sniffer_thread.start()
        time.sleep(0.08)

    try:
        sock.settimeout(0.25)
        deadline = time.monotonic() + timeout
        last_send = 0.0
        while time.monotonic() < deadline and not stop_flag.is_set():
            now = time.monotonic()
            if now - last_send >= 0.45:
                sock.sendto(bytes([CAM_MAGIC, PKT_LAN_SEARCH, 0, 0]), (target_ip, 32108))
                if last_send > 0.0:
                    sock.sendto(bytes([CAM_MAGIC, PKT_LAN_SEARCH_EXT, 0, 0]), (target_ip, 32108))
                last_send = now
            try:
                data, addr = sock.recvfrom(4096)
                if len(data) >= 24 and data[0] == CAM_MAGIC and data[1] == PKT_PUNCH_PKT:
                    _record(addr[0], addr[1], data[4:24])
            except socket.timeout:
                continue
    finally:
        stop_flag.set()
        if sniffer_thread:
            sniffer_thread.join(timeout=0.5)
        if own_sock:
            sock.close()

    with found_lock:
        return list(found_by_uid.values())


def discover_camera(
    target_ip: str = "192.168.238.1",
    iface: str | None = None,
    timeout: float = 3.0,
    sock: socket.socket | None = None,
) -> DiscoveredCamera:
    """Discover the first PPPP camera at ``target_ip`` (unicast or subnet broadcast)."""
    cams = discover_all_cameras(
        target_ip=target_ip,
        iface=iface,
        timeout=timeout,
        sock=sock,
        stop_on_first=True,
    )
    if not cams:
        raise TimeoutError(f"No PPPP camera responded at {target_ip}:32108 within {timeout:.1f}s")
    return cams[0]


class PpppCameraClient:
    """Thread-safe persistent PPPP (Binary + JSON) session with live MJPEG & G.711 audio."""

    def __init__(
        self,
        camera_ip: str = "192.168.238.1",
        iface: str | None = None,
        username: str = "admin",
        password: str = "",
        resolution: str = "hd",
        protocol: str = "auto",
        audio_codec: str = "alaw",
        auto_stream: bool = True,
        on_before_connect: Callable[[], tuple[str, str | None] | str | None] | None = None,
    ) -> None:
        self.camera_ip = camera_ip
        self.iface = iface
        self.username = username
        self.password = password  # If empty, resolved from camera family defaults ('admin' or '6666')
        self.resolution = resolution
        self.protocol_mode = protocol
        self.active_protocol = "binary"
        self.audio_codec = audio_codec
        self.auto_stream = auto_stream
        self.on_before_connect = on_before_connect

        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._rdy_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.camera: DiscoveredCamera | None = None
        self.connected = False
        self.logged_in = False
        self.status: dict[str, Any] = {}
        self.last_error: str | None = None

        self._ticket = b"\x00\x00\x00\x00"
        self._out_idx = 0
        self._waiters: dict[int, tuple[threading.Event, list[Any]]] = {}
        self._waiter_lock = threading.Lock()

        # Video state
        self.streaming = False
        self._video_chunks: dict[int, bytes] = {}
        self._video_expected_len: dict[int, int] = {}
        self._video_boundaries: list[int] = []
        self._video_epoch = 0
        self._last_vid_raw_idx = 0
        self._last_published_idx = -1

        self._frame_cond = threading.Condition()
        self._latest_frame: bytes | None = None
        self._frame_seq = 0
        self._frame_times: list[float] = []
        self.fps: float = 0.0
        self.last_frame_bytes: int = 0
        self.total_frames: int = 0
        self._frame_listeners: list[Callable[[bytes], None]] = []
        self._listener_lock = threading.Lock()

        # Motion telemetry
        self.motion_score: float = 0.0
        self.motion_threshold: float = 18.0
        self.last_motion_at: float | None = None
        self.motion_events: collections.deque[dict[str, Any]] = collections.deque(maxlen=25)

        # Audio state (on-demand ref-counted)
        self.audio_streaming = False
        self._audio_clients = 0
        self._audio_lock = threading.Lock()
        self._audio_cond = threading.Condition()
        self._audio_chunks: collections.deque[tuple[int, bytes]] = collections.deque(maxlen=128)
        self._audio_seq = 0
        self.total_audio_bytes = 0

        self._last_rx = 0.0
        self._last_alive_tx = 0.0

    def add_frame_listener(self, fn: Callable[[bytes], None]) -> None:
        with self._listener_lock:
            if fn not in self._frame_listeners:
                self._frame_listeners.append(fn)

    def remove_frame_listener(self, fn: Callable[[bytes], None]) -> None:
        with self._listener_lock:
            if fn in self._frame_listeners:
                self._frame_listeners.remove(fn)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run_forever, name="pppp-client", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._frame_cond:
            self._frame_cond.notify_all()
        with self._audio_cond:
            self._audio_cond.notify_all()
        self._close_socket(send_close=True)
        if self._thread:
            self._thread.join(timeout=2.0)

    def _close_socket(self, send_close: bool = False) -> None:
        sock = self._sock
        cam = self.camera
        if sock and send_close and cam:
            try:
                sock.sendto(bytes([CAM_MAGIC, PKT_CLOSE, 0, 0]), (cam.ip, cam.port))
            except OSError:
                pass
        self._sock = None
        self.connected = False
        self.logged_in = False
        self.streaming = False
        self.audio_streaming = False
        if sock:
            try:
                sock.close()
            except OSError:
                pass

    def _reset_video_state(self) -> None:
        self._video_chunks.clear()
        self._video_expected_len.clear()
        self._video_boundaries.clear()
        self._video_epoch = 0
        self._last_vid_raw_idx = 0
        self._last_published_idx = -1

    def _send_raw(self, data: bytes) -> None:
        with self._send_lock:
            if not self._sock or not self.camera:
                raise RuntimeError("Camera session is not connected")
            self._sock.sendto(data, (self.camera.ip, self.camera.port))

    def _effective_password(self) -> str:
        if self.password:
            return self.password
        if self.camera:
            return self.camera.family["default_password"]
        return "6666" if self.active_protocol == "json" else "admin"

    def send_binary_cmd(
        self,
        cmd: int,
        payload: bytes = b"",
        dest: int = 0x0000,
        expect_ack_cmd: int | None = None,
        timeout: float = 3.0,
    ) -> tuple[bytes, bytes] | None:
        waiter_ev: threading.Event | None = None
        box: list[Any] = []
        if expect_ack_cmd is not None:
            waiter_ev = threading.Event()
            with self._waiter_lock:
                self._waiters[expect_ack_cmd] = (waiter_ev, box)

        with self._send_lock:
            if not self._sock or not self.camera:
                raise RuntimeError("Camera session is not connected")
            body = struct.pack("<2s3H", START_CMD, cmd, len(payload) + 4, dest) + self._ticket
            if payload:
                body += xq_encode(payload, 4)
            drw = struct.pack(">BBHBBH", CAM_MAGIC, PKT_DRW, 4 + len(body), 0xD1, 0, self._out_idx) + body
            self._out_idx = (self._out_idx + 1) & 0xFFFF
            self._sock.sendto(drw, (self.camera.ip, self.camera.port))

        if waiter_ev is not None:
            try:
                if waiter_ev.wait(timeout=timeout) and box:
                    return box[0]
                return None
            finally:
                with self._waiter_lock:
                    self._waiters.pop(expect_ack_cmd, None)
        return None

    def send_json_cmd(
        self,
        cmd_id: int,
        pro: str,
        expect_response: bool = False,
        timeout: float = 3.0,
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        waiter_ev: threading.Event | None = None
        box: list[Any] = []
        if expect_response:
            waiter_ev = threading.Event()
            with self._waiter_lock:
                self._waiters[cmd_id] = (waiter_ev, box)

        payload_obj = {
            "pro": pro,
            "cmd": cmd_id,
            "user": self.username,
            "pwd": self._effective_password(),
            "devmac": "0000",
            **kwargs,
        }
        raw_json = json.dumps(payload_obj).encode("utf-8")
        body = JSON_PREAMBLE + struct.pack("<I", len(raw_json)) + raw_json
        with self._send_lock:
            if not self._sock or not self.camera:
                raise RuntimeError("Camera session is not connected")
            drw = struct.pack(">BBHBBH", CAM_MAGIC, PKT_DRW, 4 + len(body), 0xD1, 0, self._out_idx) + body
            self._out_idx = (self._out_idx + 1) & 0xFFFF
            self._sock.sendto(drw, (self.camera.ip, self.camera.port))

        if waiter_ev is not None:
            try:
                if waiter_ev.wait(timeout=timeout) and box:
                    return box[0]
                return None
            finally:
                with self._waiter_lock:
                    self._waiters.pop(cmd_id, None)
        return None

    def _run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self._connect_and_serve()
            except Exception as exc:
                self.last_error = str(exc)
                log.warning("PPPP session error: %s", exc)
            finally:
                self._close_socket(send_close=True)
            if not self._stop.is_set():
                time.sleep(1.5)

    def _connect_and_serve(self) -> None:
        if self.on_before_connect:
            res = self.on_before_connect()
            if isinstance(res, tuple):
                new_ip, new_iface = res
                if new_ip:
                    self.camera_ip = new_ip
                if new_iface is not None:
                    self.iface = new_iface
            elif isinstance(res, str) and res:
                self.camera_ip = res

        self._reset_video_state()
        self._ticket = b"\x00\x00\x00\x00"
        self._out_idx = 0
        self._rdy_event.clear()

        sock = _bind_udp_socket(iface=self.iface)
        self._sock = sock
        cam = discover_camera(target_ip=self.camera_ip, iface=self.iface, timeout=3.0, sock=sock)
        self.camera = cam
        self.last_error = None

        if self.protocol_mode == "auto":
            self.active_protocol = cam.family["protocol"]
        else:
            self.active_protocol = self.protocol_mode
        log.info(
            "Discovered camera %s at %s:%d (protocol=%s)",
            cam.uid_dashed,
            cam.ip,
            cam.port,
            self.active_protocol,
        )

        # Open conntrack & complete PPPP handshake
        self._send_raw(struct.pack(">BBH", CAM_MAGIC, PKT_PUNCH_PKT, len(cam.uid_bytes)) + cam.uid_bytes)
        if self.active_protocol == "binary":
            self._send_raw(struct.pack(">BBH", CAM_MAGIC, PKT_P2P_RDY, len(cam.uid_bytes)) + cam.uid_bytes)
        self.connected = True
        self._last_rx = time.monotonic()
        self._last_alive_tx = time.monotonic()

        ready_thread = threading.Thread(target=self._bootstrap_session, daemon=True)
        ready_thread.start()

        sock.settimeout(0.25)
        while not self._stop.is_set() and self._sock is sock:
            now = time.monotonic()
            if now - self._last_alive_tx >= 5.0:
                self._send_raw(bytes([CAM_MAGIC, PKT_P2P_ALIVE, 0, 0]))
                self._last_alive_tx = now
            if now - self._last_rx > 15.0:
                raise TimeoutError("Camera keepalive timeout (no packets for 15s)")

            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 4 or data[0] != CAM_MAGIC:
                continue
            self._last_rx = time.monotonic()
            pkt_type = data[1]
            plen = struct.unpack_from(">H", data, 2)[0]

            if pkt_type == PKT_P2P_ALIVE:
                self._send_raw(bytes([CAM_MAGIC, PKT_P2P_ALIVE_ACK, 0, 0]))
            elif pkt_type == PKT_P2P_RDY:
                self._rdy_event.set()
            elif pkt_type == PKT_PUNCH_PKT:
                self._send_raw(struct.pack(">BBH", CAM_MAGIC, PKT_P2P_RDY, len(cam.uid_bytes)) + cam.uid_bytes)
            elif pkt_type == PKT_CLOSE:
                log.info("Camera closed PPPP session")
                return
            elif pkt_type == PKT_DRW and len(data) >= 8:
                ch = data[5]
                ridx = struct.unpack_from(">H", data, 6)[0]
                ack = struct.pack(">BBHBBHH", CAM_MAGIC, PKT_DRW_ACK, 6, 0xD1, ch, 1, ridx)
                self._send_raw(ack)
                payload = data[8 : 4 + plen]
                if ch == 0:
                    self._handle_cmd_drw(payload)
                elif ch == 1:
                    self._handle_video_drw(ridx, payload)
                elif ch == 2:
                    self._handle_audio_drw(payload)

    def _bootstrap_session(self) -> None:
        self._rdy_event.wait(timeout=1.5)
        time.sleep(0.1)
        if not self.connected:
            return

        if self.active_protocol == "json":
            res = self.send_json_cmd(JSON_CMD_CHECK_USER, "check_user", expect_response=True, timeout=3.0)
            if res and res.get("result") == 0:
                self.logged_in = True
                log.info("Logged in (JSON) to %s", self.camera.uid_dashed if self.camera else "?")
            parms = self.send_json_cmd(JSON_CMD_GET_PARMS, "get_parms", expect_response=True, timeout=3.0)
            if parms:
                self.status = {
                    "firmware": parms.get("sysver") or parms.get("mcuver") or "",
                    "sensor": parms.get("sensor", ""),
                    "bat_level_mv": parms.get("batValue"),
                    "ir_cut": parms.get("icut", 0),
                    "lamp": parms.get("lamp", 0),
                    "raw_json": parms,
                }
            if self.auto_stream:
                self.send_json_cmd(JSON_CMD_STREAM, "stream", video=1)
                self.streaming = True
            return

        # Binary protocol bootstrap
        cred_payload = struct.pack(
            ">32s128s",
            self.username.encode("utf-8"),
            self._effective_password().encode("utf-8"),
        )
        resp = self.send_binary_cmd(
            CMD_SYSTEM_USER_CHK, cred_payload, dest=0x00FF, expect_ack_cmd=ACK_SYSTEM_USER_CHK, timeout=3.0
        )
        if resp:
            _tok, rdata = resp
            if len(rdata) >= 8:
                self._ticket = rdata[4:8]
                self.logged_in = True
                log.info("Logged in to %s (ticket=%s)", self.camera.uid_dashed if self.camera else "?", self._ticket.hex())
        st = self.send_binary_cmd(CMD_SYSTEM_STATUS_GET, expect_ack_cmd=ACK_SYSTEM_STATUS_GET, timeout=2.5)
        if st:
            self.status = parse_dev_status(st[1])
        if self.auto_stream:
            if self.resolution != "hd":
                self.set_resolution(self.resolution, wait_ack=True)
            self.send_binary_cmd(CMD_PEER_LIVEVIDEO_START, expect_ack_cmd=ACK_PEER_LIVEVIDEO_START, timeout=2.5)
            self.streaming = True
        with self._audio_lock:
            if self._audio_clients > 0:
                self.send_binary_cmd(CMD_PEER_LIVEAUDIO_START)
                self.audio_streaming = True

    def _handle_cmd_drw(self, payload: bytes) -> None:
        if len(payload) >= 12 and payload[:2] == JSON_START_CMD:
            try:
                obj = json.loads(payload[8:].decode("utf-8", errors="ignore").rstrip("\x00"))
                cmd_id = obj.get("cmd")
                if isinstance(cmd_id, int):
                    with self._waiter_lock:
                        entry = self._waiters.get(cmd_id)
                        if entry:
                            ev, box = entry
                            box.append(obj)
                            ev.set()
            except ValueError:
                pass
            return

        if len(payload) < 12 or payload[:2] != START_CMD:
            return
        _, rcmd, _rlen, _rdest = struct.unpack_from("<2s3H", payload, 0)
        rtok = payload[8:12]
        rdata = xq_decode(payload[12:], 4) if len(payload) > 12 else b""
        with self._waiter_lock:
            entry = self._waiters.get(rcmd)
            if entry:
                ev, box = entry
                box.append((rtok, rdata))
                ev.set()

    def _handle_audio_drw(self, payload: bytes) -> None:
        if payload.startswith(VIDEO_MARKER) and len(payload) >= 0x20:
            payload = payload[0x20:]
        if not payload:
            return
        pcm = decode_g711(payload, codec=self.audio_codec)
        self.total_audio_bytes += len(pcm)
        with self._audio_cond:
            self._audio_seq += 1
            self._audio_chunks.append((self._audio_seq, pcm))
            self._audio_cond.notify_all()

    def _handle_video_drw(self, raw_idx: int, payload: bytes) -> None:
        # Handle FTYC muxed audio packets inside DRW channel 1 (stream type 0x06)
        if payload.startswith(VIDEO_MARKER) and len(payload) >= 0x20 and payload[4] == 0x06:
            self._handle_audio_drw(payload[0x20:])
            return

        # Handle 16-bit DRW index wraparound
        if self._last_vid_raw_idx > 0xFF00 and raw_idx < 0x0100:
            self._video_epoch += 1
            pkt_epoch = self._video_epoch
        elif self._video_epoch > 0 and self._last_vid_raw_idx < 0x0100 and raw_idx > 0xFF00:
            pkt_epoch = self._video_epoch - 1
        else:
            pkt_epoch = self._video_epoch
        if raw_idx > self._last_vid_raw_idx or (self._last_vid_raw_idx > 0xFF00 and raw_idx < 0x0100):
            self._last_vid_raw_idx = raw_idx

        full_idx = raw_idx + (0x10000 * pkt_epoch)
        if payload.startswith(VIDEO_MARKER) and len(payload) >= 0x20:
            expected_len = struct.unpack_from("<I", payload, 16)[0]
            self._video_expected_len[full_idx] = expected_len
            self._video_chunks[full_idx] = payload[0x20:]
            if not self._video_boundaries or full_idx > self._video_boundaries[-1]:
                self._video_boundaries.append(full_idx)
        else:
            self._video_chunks[full_idx] = payload

        self._try_assemble_frame()

    def _try_assemble_frame(self) -> None:
        if len(self._video_boundaries) < 2:
            return
        start_idx = self._video_boundaries[-2]
        end_idx = self._video_boundaries[-1]
        if start_idx <= self._last_published_idx:
            return

        parts: list[bytes] = []
        complete = True
        for idx in range(start_idx, end_idx):
            chunk = self._video_chunks.get(idx)
            if chunk is None:
                complete = False
                break
            parts.append(chunk)

        if complete:
            frame = b"".join(parts)
            expected = self._video_expected_len.get(start_idx, 0)
            if expected and len(frame) > expected:
                frame = frame[:expected]
            if frame.startswith(b"\xff\xd8") and frame.endswith(b"\xff\xd9"):
                self._last_published_idx = start_idx
                now = time.monotonic()
                self._frame_times.append(now)
                cutoff = now - 3.0
                self._frame_times = [t for t in self._frame_times if t >= cutoff]
                if len(self._frame_times) >= 2:
                    span = self._frame_times[-1] - self._frame_times[0]
                    self.fps = round((len(self._frame_times) - 1) / span, 1) if span > 0 else 0.0
                self.last_frame_bytes = len(frame)
                self.total_frames += 1

                # Motion activity telemetry
                score = compute_motion_score(self._latest_frame, frame)
                self.motion_score = score
                if score >= self.motion_threshold:
                    ts = time.time()
                    if self.last_motion_at is None or (ts - self.last_motion_at) >= 2.0:
                        self.last_motion_at = ts
                        self.motion_events.appendleft(
                            {
                                "timestamp": datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S"),
                                "epoch": round(ts, 2),
                                "score": score,
                                "frame_bytes": len(frame),
                            }
                        )

                with self._frame_cond:
                    self._latest_frame = frame
                    self._frame_seq += 1
                    self._frame_cond.notify_all()

                with self._listener_lock:
                    listeners = list(self._frame_listeners)
                for fn in listeners:
                    try:
                        fn(frame)
                    except Exception:
                        log.debug("Frame listener error", exc_info=True)

        prune_before = start_idx
        if len(self._video_boundaries) > 4:
            prune_before = self._video_boundaries[-3]
            self._video_boundaries = self._video_boundaries[-3:]
        for k in [k for k in self._video_chunks if k < prune_before]:
            del self._video_chunks[k]
        for k in [k for k in self._video_expected_len if k < prune_before]:
            del self._video_expected_len[k]

    def wait_for_frame(self, last_seq: int = 0, timeout: float = 5.0) -> tuple[int, bytes | None]:
        with self._frame_cond:
            self._frame_cond.wait_for(
                lambda: self._frame_seq > last_seq or self._stop.is_set(),
                timeout=timeout,
            )
            return self._frame_seq, self._latest_frame

    def get_latest_frame(self) -> bytes | None:
        with self._frame_cond:
            return self._latest_frame

    # --- On-demand audio stream management ----------------------------------

    def acquire_audio(self) -> None:
        with self._audio_lock:
            self._audio_clients += 1
            if self._audio_clients == 1 and self.connected and self.active_protocol == "binary":
                try:
                    self.send_binary_cmd(CMD_PEER_LIVEAUDIO_START)
                    self.audio_streaming = True
                except Exception:
                    pass

    def release_audio(self) -> None:
        with self._audio_lock:
            self._audio_clients = max(0, self._audio_clients - 1)
            if self._audio_clients == 0 and self.connected and self.active_protocol == "binary":
                try:
                    self.send_binary_cmd(CMD_PEER_LIVEAUDIO_STOP)
                except Exception:
                    pass
                self.audio_streaming = False

    def wait_for_audio(self, last_seq: int = 0, timeout: float = 2.0) -> tuple[int, list[bytes]]:
        with self._audio_cond:
            self._audio_cond.wait_for(
                lambda: self._audio_seq > last_seq or self._stop.is_set(),
                timeout=timeout,
            )
            chunks = [data for seq, data in self._audio_chunks if seq > last_seq]
            return self._audio_seq, chunks

    # --- High-level camera controls -----------------------------------------

    def get_info(self) -> dict[str, Any]:
        return {
            "connected": self.connected,
            "logged_in": self.logged_in,
            "streaming": self.streaming,
            "audio_streaming": self.audio_streaming,
            "audio_codec": self.audio_codec,
            "protocol": self.active_protocol,
            "fps": self.fps,
            "last_frame_bytes": self.last_frame_bytes,
            "total_frames": self.total_frames,
            "total_audio_bytes": self.total_audio_bytes,
            "resolution": self.resolution,
            "motion_score": self.motion_score,
            "motion_threshold": self.motion_threshold,
            "motion_events": list(self.motion_events)[:10],
            "last_error": self.last_error,
            "camera": self.camera.to_dict() if self.camera else None,
            "status": self.status,
            "iface": self.iface,
        }

    def ptz_move(self, direction: str) -> None:
        key = direction.lower()
        if self.active_protocol == "json":
            if key == "stop":
                for stop_k in ("left_stop", "right_stop", "up_stop", "down_stop"):
                    self.send_json_cmd(JSON_CMD_PTZ_CONTROL, "ptz_control", parms=0, value=JSON_PTZ_VALUES[stop_k])
                return
            if key not in JSON_PTZ_VALUES:
                raise ValueError(f"Unsupported JSON PTZ direction: {direction}")
            self.send_json_cmd(JSON_CMD_PTZ_CONTROL, "ptz_control", parms=0, value=JSON_PTZ_VALUES[key])
            return

        if key not in PTZ_DIRECTIONS:
            raise ValueError(f"Unknown PTZ direction: {direction}")
        self.send_binary_cmd(CMD_PASSTHROUGH_STRING_PUT, build_ptz_passthrough(PTZ_DIRECTIONS[key]))

    def ptz_stop(self) -> None:
        self.ptz_move("stop")

    def ptz_step(self, direction: str, duration: float = 0.3) -> None:
        self.ptz_move(direction)
        if direction.lower() not in ("stop", "center", "original", "up_down", "left_right"):
            time.sleep(max(0.05, min(duration, 2.0)))
            self.ptz_stop()

    def set_video_param(self, name: str, value: int | str, wait_ack: bool = False) -> None:
        key = name.lower()
        if key not in VIDEO_PARAM_IDS:
            raise ValueError(f"Unknown video param: {name} (choose from {list(VIDEO_PARAM_IDS)})")
        if key == "resolution":
            self.set_resolution(str(value), wait_ack=wait_ack)
            return
        if key == "rotate":
            self.set_rotate(str(value))
            return
        int_val = int(value)
        if self.active_protocol == "json":
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", **{key: int_val})
            return
        payload = struct.pack("<II", VIDEO_PARAM_IDS[key], int_val)
        self.send_binary_cmd(
            CMD_PEER_VIDEOPARAM_SET,
            payload,
            expect_ack_cmd=ACK_PEER_VIDEOPARAM_SET if wait_ack else None,
            timeout=2.0,
        )

    def set_resolution(self, name: str, wait_ack: bool = False) -> None:
        key = name.lower()
        if key not in VIDEO_RESOLUTIONS:
            raise ValueError(f"Unknown resolution: {name} (choose from {list(VIDEO_RESOLUTIONS)})")
        self.resolution = key
        if self.active_protocol == "json":
            mode = 1 if VIDEO_RESOLUTIONS[key] >= 1 else 2
            self.send_json_cmd(JSON_CMD_STREAM, "stream", video=mode)
            return
        payload = struct.pack("<II", VIDEO_PARAM_IDS["resolution"], VIDEO_RESOLUTIONS[key])
        self.send_binary_cmd(
            CMD_PEER_VIDEOPARAM_SET,
            payload,
            expect_ack_cmd=ACK_PEER_VIDEOPARAM_SET if wait_ack else None,
            timeout=2.0,
        )

    def set_rotate(self, mode: str) -> None:
        key = mode.lower()
        if key not in VIDEO_ROTATIONS:
            raise ValueError(f"Unknown rotation: {mode} (choose from {list(VIDEO_ROTATIONS)})")
        if self.active_protocol == "json":
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", rotmir=VIDEO_ROTATIONS[key])
            return
        payload = struct.pack("<II", VIDEO_PARAM_IDS["rotate"], VIDEO_ROTATIONS[key])
        self.send_binary_cmd(CMD_PEER_VIDEOPARAM_SET, payload)

    def toggle_white_light(self) -> None:
        if self.active_protocol == "json":
            cur = int(self.status.get("lamp", 0))
            nxt = 0 if cur else 1
            self.status["lamp"] = nxt
            self.send_json_cmd(JSON_CMD_SET_WHITELIGHT, "set_whitelight", status=nxt)
            return
        self.send_binary_cmd(CMD_PEER_LIGHTFILL_ONOFF)

    def toggle_ir(self) -> None:
        if self.active_protocol == "json":
            cur = int(self.status.get("ir_cut", 0))
            nxt = 0 if cur else 1
            self.status["ir_cut"] = nxt
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", icut=nxt)
            return
        self.send_binary_cmd(CMD_PEER_IRCUT_ONOFF)

    def sync_clock(self) -> dict[str, Any]:
        now = datetime.datetime.now().astimezone()
        offset = now.utcoffset()
        tz_west = -int(offset.total_seconds()) if offset else 0
        if self.active_protocol == "binary":
            payload = struct.pack("<Ii8x64s", int(now.timestamp()), tz_west, b"time.windows.com")
            self.send_binary_cmd(CMD_SYSTEM_DATETIME_SET, payload)
        return {"timestamp": int(now.timestamp()), "tz_west_seconds": tz_west}

    def scan_wifi(self, timeout: float = 6.0) -> list[dict[str, Any]]:
        if self.active_protocol == "json":
            res = self.send_json_cmd(JSON_CMD_SCAN_WIFI, "scan_wifi", expect_response=True, timeout=timeout)
            if not res:
                raise TimeoutError("Camera did not reply to JSON Wi-Fi scan")
            nets = []
            for item in res.get("wifi_list") or res.get("list") or []:
                nets.append(
                    {
                        "ssid": item.get("ssid", ""),
                        "bssid": item.get("mac", ""),
                        "security": item.get("enctype", 0),
                        "rssi": item.get("signal", 0),
                        "channel": item.get("channel", 0),
                    }
                )
            return nets

        was_streaming = self.streaming
        if was_streaming:
            self.send_binary_cmd(CMD_PEER_LIVEVIDEO_STOP, expect_ack_cmd=ACK_PEER_LIVEVIDEO_STOP, timeout=1.5)
            self.streaming = False
            time.sleep(0.2)
        try:
            resp = self.send_binary_cmd(CMD_NET_WIFI_SCAN, expect_ack_cmd=ACK_NET_WIFI_SCAN, timeout=timeout)
            if not resp:
                raise TimeoutError("Camera did not reply to Wi-Fi scan request")
            tok, data = resp
            count = struct.unpack("<I", tok)[0]
            return parse_wifi_scan(count, data)
        finally:
            if was_streaming and self.connected:
                self.send_binary_cmd(CMD_PEER_LIVEVIDEO_START, expect_ack_cmd=ACK_PEER_LIVEVIDEO_START, timeout=2.0)
                self.streaming = True

    def provision_wifi(self, ssid: str, password: str, channel: int = 0) -> bool:
        if not ssid:
            raise ValueError("SSID cannot be empty")
        if self.active_protocol == "json":
            res = self.send_json_cmd(
                JSON_CMD_SET_WIFI,
                "set_wifi",
                expect_response=True,
                timeout=4.0,
                ssid=ssid,
                wifipwd=password,
            )
            return bool(res)

        if self.streaming:
            self.send_binary_cmd(CMD_PEER_LIVEVIDEO_STOP, expect_ack_cmd=ACK_PEER_LIVEVIDEO_STOP, timeout=1.5)
            self.streaming = False
            time.sleep(0.2)
        payload = build_wifi_provision_payload(ssid=ssid, password=password, channel=channel)
        resp = self.send_binary_cmd(
            CMD_NET_WIFISETTING_SET, payload, expect_ack_cmd=ACK_NET_WIFISETTING_SET, timeout=4.0
        )
        return resp is not None

    def reboot(self) -> None:
        if self.active_protocol == "json":
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", reboot=1)
            return
        self.send_binary_cmd(CMD_SYSTEM_REBOOT)
