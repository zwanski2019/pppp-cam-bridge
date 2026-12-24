"""Pure-Python PPPP Binary & JSON protocol client for budget IP cameras.

Supports:
- Binary protocol cameras: PTZA, PTZD, FTYC, BATE, TBAT, ACCQ (Beken BK7252 / YsxLite / FtyCamPro)
- JSON protocol cameras: DGOK, DGOA, DGOB, DGB, DBG (A9 / X5 / HDWiFiCamPro / vi365)
- Both plain UDP and XOR1-encrypted UDP PPPP packet transport layers.

Stateless wire protocol constants, cipher, and parsers live in
``pppp_cam_bridge.protocol`` and are re-exported here for backward compatibility.
"""

from __future__ import annotations

import bisect
import collections
import datetime
import errno
import json
import logging
import socket
import struct
import threading
import time
from typing import Any, Callable

from .audio import decode_g711
from .config import (
    validate_audio_codec,
    validate_iface_name,
    validate_positive_float,
    validate_protocol,
    validate_resolution,
    validate_video_param,
    validate_wifi_channel,
    validate_wifi_credentials,
)
from .diagnostics import build_runtime_diagnostics
from .errors import (
    AuthenticationError,
    BridgeError,
    DeviceTimeoutError,
    ProtocolError,
    redact_mapping,
    redact_text,
    structured_error_from_exception,
)
from .protocol import (  # noqa: F401 - re-exported for backward compatibility
    ACK_NET_WIFISETTING_GET,
    ACK_NET_WIFISETTING_SET,
    ACK_NET_WIFI_SCAN,
    ACK_PEER_LIVEAUDIO_START,
    ACK_PEER_LIVEAUDIO_STOP,
    ACK_PEER_LIVEVIDEO_START,
    ACK_PEER_LIVEVIDEO_STOP,
    ACK_PEER_VIDEOPARAM_GET,
    ACK_PEER_VIDEOPARAM_SET,
    ACK_SD_INFO_GET,
    ACK_SYSTEM_DATETIME_GET,
    ACK_SYSTEM_INF_GET,
    ACK_SYSTEM_STATUS_GET,
    ACK_SYSTEM_USER_CHK,
    BINARY_ACK_STATUS_CODES,
    CAM_MAGIC,
    CMD_NET_WIFISETTING_GET,
    CMD_NET_WIFISETTING_SET,
    CMD_NET_WIFI_SCAN,
    CMD_PASSTHROUGH_STRING_PUT,
    CMD_PEER_IRCUT_ONOFF,
    CMD_PEER_LIGHTFILL_ONOFF,
    CMD_PEER_LIVEAUDIO_START,
    CMD_PEER_LIVEAUDIO_STOP,
    CMD_PEER_LIVEVIDEO_START,
    CMD_PEER_LIVEVIDEO_STOP,
    CMD_PEER_VIDEOPARAM_GET,
    CMD_PEER_VIDEOPARAM_SET,
    CMD_PTZ_SET,
    CMD_SD_INFO_GET,
    CMD_SYSTEM_DATETIME_GET,
    CMD_SYSTEM_DATETIME_SET,
    CMD_SYSTEM_INF_GET,
    CMD_SYSTEM_REBOOT,
    CMD_SYSTEM_STATUS_GET,
    CMD_SYSTEM_USER_CHK,
    JSON_CMD_CHECK_USER,
    JSON_CMD_DEV_CONTROL,
    JSON_CMD_GET_PARMS,
    JSON_CMD_GET_RECORD_PARAM,
    JSON_CMD_GET_WHITELIGHT,
    JSON_CMD_GET_WIFI,
    JSON_CMD_PTZ_CONTROL,
    JSON_CMD_SCAN_WIFI,
    JSON_CMD_SET_DATETIME,
    JSON_CMD_SET_WHITELIGHT,
    JSON_CMD_SET_WIFI,
    JSON_CMD_STREAM,
    JSON_PREAMBLE,
    JSON_PREFIXES,
    JSON_PTZ_VALUES,
    JSON_START_CMD,
    PASSTHROUGH_START,
    PKT_CLOSE,
    PKT_DRW,
    PKT_DRW_ACK,
    PKT_LAN_SEARCH,
    PKT_LAN_SEARCH_EXT,
    PKT_P2P_ALIVE,
    PKT_P2P_ALIVE_ACK,
    PKT_P2P_RDY,
    PKT_PUNCH_PKT,
    PTZ_DIRECTIONS,
    PTZ_PARAM_TYPE_DIRECTION,
    PTZ_PARAM_TYPE_PREFAB,
    PTZ_PREFAB_DEL,
    PTZ_PREFAB_GET,
    PTZ_PREFAB_REC,
    PTZ_PREFAB_SET,
    START_CMD,
    VIDEO_MARKER,
    VIDEO_PARAM_IDS,
    VIDEO_RESOLUTIONS,
    VIDEO_ROTATIONS,
    XOR1_ENC_KEY,
    XOR1_KEY_TABLE,
    DiscoveredCamera,
    build_ptz_passthrough,
    build_ptz_preset_passthrough,
    build_wifi_provision_payload,
    compute_motion_score,
    decode_transport_packet,
    decode_uid_bytes,
    describe_binary_ack_status,
    detect_camera_family,
    encode_transport_packet,
    encode_uid_bytes,
    format_timezone_offset,
    parse_dev_status,
    parse_wifi_scan,
    xor1_decode,
    xor1_encode,
    xq_decode,
    xq_encode,
)

log = logging.getLogger("pppp_cam_bridge.pppp")

DEFAULT_DISCOVERY_PORT = 32108
MAX_PENDING_VIDEO_CHUNKS = 512
_BASE_BACKOFF_SECONDS = 1.5
_MAX_BACKOFF_SECONDS = 15.0


def _get_iface_ipv4(iface: str) -> str | None:
    try:
        import fcntl
    except ImportError:
        return None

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
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if iface:
            safe_iface = validate_iface_name(iface)
            so_bindtodevice = getattr(socket, "SO_BINDTODEVICE", 25)
            try:
                sock.setsockopt(socket.SOL_SOCKET, so_bindtodevice, safe_iface.encode("utf-8"))
            except PermissionError:
                log.debug("SO_BINDTODEVICE on %s requires CAP_NET_RAW; falling back to IP bind", safe_iface)
            except OSError as exc:
                if exc.errno == errno.ENODEV:
                    raise BridgeError(
                        f"Network interface {safe_iface!r} does not exist (No such device).",
                        code="NET_SOCKET_ERROR",
                        category="network",
                        remediation="Run `ip -brief addr` to verify the interface name.",
                        details={"iface": safe_iface},
                    ) from exc
                log.debug("SO_BINDTODEVICE unavailable on %s: %s", safe_iface, exc)
            if local_ip == "0.0.0.0":
                detected = _get_iface_ipv4(safe_iface)
                if detected:
                    local_ip = detected
        sock.bind((local_ip, 0))
        return sock
    except Exception:
        sock.close()
        raise


def _open_raw_packet_sniffer(iface: str) -> socket.socket | None:
    """Open an AF_PACKET socket on ``iface`` if permitted (supports non-root CAP_NET_RAW)."""
    if not hasattr(socket, "AF_PACKET"):
        return None
    try:
        rs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except (PermissionError, OSError) as exc:
        log.debug("AF_PACKET sniffer unavailable (%s); using standard UDP discovery", exc)
        return None
    try:
        rs.bind((iface, 0))
        rs.settimeout(0.1)
        return rs
    except OSError as exc:
        rs.close()
        log.debug("AF_PACKET bind failed on %s (%s); using standard UDP discovery", iface, exc)
        return None


def discover_all_cameras(
    target_ip: str = "255.255.255.255",
    iface: str | None = None,
    timeout: float = 2.5,
    sock: socket.socket | None = None,
    stop_on_first: bool = False,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
) -> list[DiscoveredCamera]:
    """Discover one or all PPPP cameras reachable via UDP 32108 (plain + XOR1), surviving stateful firewalls."""
    own_sock = sock is None
    if sock is None:
        sock = _bind_udp_socket(iface=iface)
    my_port = sock.getsockname()[1]

    found_by_uid: dict[str, DiscoveredCamera] = {}
    found_lock = threading.Lock()
    stop_flag = threading.Event()
    sniffer_thread: threading.Thread | None = None

    def _handle_reply(ip: str, port: int, raw_payload: bytes) -> None:
        decoded_pair = decode_transport_packet(raw_payload)
        if decoded_pair is None:
            return
        encryption, pkt = decoded_pair
        if len(pkt) < 24 or pkt[0] != CAM_MAGIC or pkt[1] != PKT_PUNCH_PKT:
            return
        try:
            prefix, serial, suffix, dashed, compact = decode_uid_bytes(pkt[4:24])
        except ValueError:
            return
        cam = DiscoveredCamera(
            ip=ip,
            port=port,
            uid_dashed=dashed,
            uid_compact=compact,
            prefix=prefix,
            serial=serial,
            suffix=suffix,
            uid_bytes=pkt[4:24],
            iface=iface or "",
            encryption=encryption,
        )
        with found_lock:
            found_by_uid[dashed] = cam
        if stop_on_first:
            stop_flag.set()

    # Attempt AF_PACKET whenever CAP_NET_RAW is available (works for both root and systemd AmbientCapabilities)
    raw_sock = _open_raw_packet_sniffer(iface) if iface else None
    if raw_sock is not None:
        def _sniff(rs: socket.socket) -> None:
            try:
                while not stop_flag.is_set():
                    try:
                        frame = rs.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if len(frame) < 42 or struct.unpack_from("!H", frame, 12)[0] != 0x0800 or frame[23] != 17:
                        continue
                    sip = socket.inet_ntoa(frame[26:30])
                    if target_ip != "255.255.255.255" and not target_ip.endswith(".255") and sip != target_ip:
                        continue
                    ihl = (frame[14] & 0x0F) * 4
                    if len(frame) < 14 + ihl + 8:
                        continue
                    sp, dp = struct.unpack_from("!HH", frame, 14 + ihl)
                    if dp != my_port:
                        continue
                    _handle_reply(sip, sp, frame[14 + ihl + 8 :])
            finally:
                try:
                    rs.close()
                except OSError:
                    pass

        sniffer_thread = threading.Thread(target=_sniff, args=(raw_sock,), daemon=True)
        sniffer_thread.start()
        time.sleep(0.08)

    plain_search = bytes([CAM_MAGIC, PKT_LAN_SEARCH, 0, 0])
    xor1_search = xor1_encode(plain_search)
    plain_search_ext = bytes([CAM_MAGIC, PKT_LAN_SEARCH_EXT, 0, 0])

    try:
        sock.settimeout(0.25)
        deadline = time.monotonic() + timeout
        last_send = 0.0
        while time.monotonic() < deadline and not stop_flag.is_set():
            now = time.monotonic()
            if now - last_send >= 0.45:
                sock.sendto(plain_search, (target_ip, discovery_port))
                sock.sendto(xor1_search, (target_ip, discovery_port))
                if last_send > 0.0:
                    sock.sendto(plain_search_ext, (target_ip, discovery_port))
                last_send = now
            try:
                data, addr = sock.recvfrom(4096)
                _handle_reply(addr[0], addr[1], data)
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
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
) -> DiscoveredCamera:
    """Discover the first PPPP camera at ``target_ip`` (unicast or subnet broadcast)."""
    cams = discover_all_cameras(
        target_ip=target_ip,
        iface=iface,
        timeout=timeout,
        sock=sock,
        stop_on_first=True,
        discovery_port=discovery_port,
    )
    if not cams:
        raise DeviceTimeoutError(
            f"No PPPP camera responded at {target_ip}:{discovery_port} within {timeout:.1f}s",
            code="PROTO_DISCOVERY_TIMEOUT",
            details={"target_ip": target_ip, "port": discovery_port, "iface": iface or "", "timeout": timeout},
        )
    return cams[0]


class PpppCameraClient:
    """Thread-safe persistent PPPP (Binary + JSON, plain + XOR1) session with live MJPEG & G.711 audio."""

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
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
    ) -> None:
        self.camera_ip = camera_ip
        self.iface = validate_iface_name(iface, allow_empty=True) or None
        self.username = username
        self.password = password  # If empty, resolved from camera family defaults ('admin' or '6666')
        self.resolution = validate_resolution(resolution)
        self.protocol_mode = validate_protocol(protocol)
        self.active_protocol = "binary" if self.protocol_mode == "auto" else self.protocol_mode
        self.active_encryption = "none"
        self.audio_codec = validate_audio_codec(audio_codec)
        self.auto_stream = auto_stream
        self.on_before_connect = on_before_connect
        self.discovery_port = discovery_port

        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._event_cond = threading.Condition()
        self._event_seq = 0
        self._stop = threading.Event()
        self._reconnect_req = threading.Event()
        self._rdy_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.camera: DiscoveredCamera | None = None
        self.connected = False
        self.logged_in = False
        self.status: dict[str, Any] = {}
        self.last_error: str | None = None
        self._recent_errors: collections.deque[dict[str, Any]] = collections.deque(maxlen=25)

        self._ticket = b"\x00\x00\x00\x00"
        self._out_idx = 0
        self._waiters: dict[int, list[tuple[threading.Event, list[Any]]]] = {}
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
        self._stream_clients = 0
        self._audio_lock = threading.Lock()
        self._audio_cond = threading.Condition()
        self._audio_chunks: collections.deque[tuple[int, bytes]] = collections.deque(maxlen=128)
        self._audio_seq = 0
        self.total_audio_bytes = 0

        # Strictly observed transport & frame telemetry
        self._started_at = time.monotonic()
        self._connected_at: float | None = None
        self._last_frame_at: float | None = None
        self._rx_packets = 0
        self._tx_packets = 0
        self._rx_bytes = 0
        self._tx_bytes = 0
        self._video_packets = 0
        self._audio_packets = 0
        self._dropped_frames = 0
        self._corrupt_frames = 0
        self._reconnect_count = 0
        self._rx_window: collections.deque[tuple[float, int]] = collections.deque(maxlen=512)
        self._backoff_seconds = _BASE_BACKOFF_SECONDS

        self._last_rx = 0.0
        self._last_alive_tx = 0.0

    def is_stopped(self) -> bool:
        return self._stop.is_set()

    def _notify_state_change(self) -> None:
        with self._event_cond:
            self._event_seq += 1
            self._event_cond.notify_all()

    def wait_for_state_change(self, last_seq: int = 0, timeout: float = 1.5) -> int:
        with self._event_cond:
            self._event_cond.wait_for(
                lambda: self._event_seq > last_seq or self._stop.is_set(),
                timeout=timeout,
            )
            return self._event_seq

    def acquire_stream(self) -> None:
        with self._state_lock:
            self._stream_clients += 1
        self._notify_state_change()

    def release_stream(self) -> None:
        with self._state_lock:
            self._stream_clients = max(0, self._stream_clients - 1)
        self._notify_state_change()

    def _record_error(self, exc_or_err: BaseException | dict[str, Any], *, log_level: int = logging.WARNING) -> dict[str, Any]:
        if isinstance(exc_or_err, dict):
            err_dict = redact_mapping(exc_or_err)
        else:
            err_dict = structured_error_from_exception(exc_or_err)
        entry = {
            "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(timespec="seconds"),
            **err_dict,
        }
        with self._state_lock:
            self.last_error = str(entry.get("message", ""))
            self._recent_errors.appendleft(entry)
        log.log(
            log_level,
            "PPPP session error: %s",
            entry.get("message", ""),
            extra={
                "error_code": entry.get("code"),
                "category": entry.get("category"),
                "details": entry.get("details"),
            },
        )
        self._notify_state_change()
        return entry

    def get_recent_errors(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._recent_errors)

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
        self._reconnect_req.clear()
        self._thread = threading.Thread(target=self._run_forever, name="pppp-client", daemon=True)
        self._thread.start()

    def reconnect(self) -> None:
        """Force an immediate clean reconnect without restarting the HTTP server."""
        with self._state_lock:
            self._backoff_seconds = _BASE_BACKOFF_SECONDS
        self._reconnect_req.set()
        self._close_socket(send_close=True)
        self._notify_state_change()

    def stop(self) -> None:
        self._stop.set()
        self._reconnect_req.set()
        with self._frame_cond:
            self._frame_cond.notify_all()
        with self._audio_cond:
            self._audio_cond.notify_all()
        self._notify_state_change()
        self._close_socket(send_close=True)
        if self._thread:
            self._thread.join(timeout=2.0)

    def _close_socket(self, send_close: bool = False) -> None:
        with self._send_lock:
            sock = self._sock
            cam = self.camera
            enc = self.active_encryption
            if sock and send_close and cam:
                try:
                    pkt = encode_transport_packet(bytes([CAM_MAGIC, PKT_CLOSE, 0, 0]), enc)
                    sock.sendto(pkt, (cam.ip, cam.port))
                except OSError:
                    pass
            self._sock = None
        with self._state_lock:
            self.connected = False
            self.logged_in = False
            self.streaming = False
            self.audio_streaming = False
            self._connected_at = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        self._notify_state_change()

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
                raise ProtocolError("Camera session is not connected", code="PROTO_NOT_CONNECTED")
            wire = encode_transport_packet(data, self.active_encryption)
            self._sock.sendto(wire, (self.camera.ip, self.camera.port))
        with self._state_lock:
            self._tx_packets += 1
            self._tx_bytes += len(wire)

    def _effective_password(self) -> str:
        if self.password:
            return self.password
        if self.camera:
            return self.camera.family["default_password"]
        return "6666" if self.active_protocol == "json" else "admin"

    def _register_waiter(self, key: int) -> tuple[threading.Event, list[Any]]:
        entry: tuple[threading.Event, list[Any]] = (threading.Event(), [])
        with self._waiter_lock:
            self._waiters.setdefault(key, []).append(entry)
        return entry

    def _unregister_waiter(self, key: int, entry: tuple[threading.Event, list[Any]]) -> None:
        with self._waiter_lock:
            lst = self._waiters.get(key)
            if not lst:
                return
            try:
                lst.remove(entry)
            except ValueError:
                pass
            if not lst:
                self._waiters.pop(key, None)

    def _resolve_waiter(self, key: int, value: Any) -> None:
        with self._waiter_lock:
            lst = self._waiters.get(key)
            if not lst:
                return
            ev, box = lst.pop(0)
            if not lst:
                self._waiters.pop(key, None)
        box.append(value)
        ev.set()

    def send_binary_cmd(
        self,
        cmd: int,
        payload: bytes = b"",
        dest: int = 0x0000,
        expect_ack_cmd: int | None = None,
        timeout: float = 3.0,
    ) -> tuple[bytes, bytes] | None:
        entry = self._register_waiter(expect_ack_cmd) if expect_ack_cmd is not None else None
        try:
            with self._send_lock:
                if not self._sock or not self.camera:
                    raise ProtocolError("Camera session is not connected", code="PROTO_NOT_CONNECTED")
                body = struct.pack("<2s3H", START_CMD, cmd, len(payload) + 4, dest) + self._ticket
                if payload:
                    body += xq_encode(payload, 4)
                drw = struct.pack(">BBHBBH", CAM_MAGIC, PKT_DRW, 4 + len(body), 0xD1, 0, self._out_idx) + body
                self._out_idx = (self._out_idx + 1) & 0xFFFF
                wire = encode_transport_packet(drw, self.active_encryption)
                self._sock.sendto(wire, (self.camera.ip, self.camera.port))
            with self._state_lock:
                self._tx_packets += 1
                self._tx_bytes += len(wire)

            if entry is not None:
                waiter_ev, box = entry
                if waiter_ev.wait(timeout=timeout) and box:
                    return box[0]
            return None
        finally:
            if expect_ack_cmd is not None and entry is not None:
                self._unregister_waiter(expect_ack_cmd, entry)

    def send_json_cmd(
        self,
        cmd_id: int,
        pro: str,
        expect_response: bool = False,
        timeout: float = 3.0,
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        entry = self._register_waiter(cmd_id) if expect_response else None
        try:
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
                    raise ProtocolError("Camera session is not connected", code="PROTO_NOT_CONNECTED")
                drw = struct.pack(">BBHBBH", CAM_MAGIC, PKT_DRW, 4 + len(body), 0xD1, 0, self._out_idx) + body
                self._out_idx = (self._out_idx + 1) & 0xFFFF
                wire = encode_transport_packet(drw, self.active_encryption)
                self._sock.sendto(wire, (self.camera.ip, self.camera.port))
            with self._state_lock:
                self._tx_packets += 1
                self._tx_bytes += len(wire)

            if entry is not None:
                waiter_ev, box = entry
                if waiter_ev.wait(timeout=timeout) and box:
                    return box[0]
            return None
        finally:
            if entry is not None:
                self._unregister_waiter(cmd_id, entry)

    def _run_forever(self) -> None:
        first_attempt = True
        while not self._stop.is_set():
            self._reconnect_req.clear()
            if not first_attempt:
                with self._state_lock:
                    self._reconnect_count += 1
            first_attempt = False
            try:
                self._connect_and_serve()
            except Exception as exc:
                self._record_error(exc, log_level=logging.WARNING)
            finally:
                self._close_socket(send_close=True)

            if self._stop.is_set():
                break
            if self._reconnect_req.is_set():
                self._reconnect_req.clear()
                continue
            # Bounded exponential backoff interruptible immediately by reconnect() or stop()
            delay = self._backoff_seconds
            self._backoff_seconds = min(_MAX_BACKOFF_SECONDS, round(self._backoff_seconds * 1.8, 2))
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline and not self._stop.is_set() and not self._reconnect_req.is_set():
                time.sleep(0.1)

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
        with self._send_lock:
            self._sock = sock
        cam = discover_camera(
            target_ip=self.camera_ip,
            iface=self.iface,
            timeout=3.0,
            sock=sock,
            discovery_port=self.discovery_port,
        )
        with self._state_lock:
            self.camera = cam
            self.last_error = None
            self.active_encryption = cam.encryption
            if self.protocol_mode == "auto":
                self.active_protocol = cam.family["protocol"]
            else:
                self.active_protocol = self.protocol_mode
        log.info(
            "Discovered camera %s at %s:%d (protocol=%s, encryption=%s)",
            cam.uid_dashed,
            cam.ip,
            cam.port,
            self.active_protocol,
            self.active_encryption,
        )

        # Open conntrack & complete PPPP handshake
        self._send_raw(struct.pack(">BBH", CAM_MAGIC, PKT_PUNCH_PKT, len(cam.uid_bytes)) + cam.uid_bytes)
        if self.active_protocol == "binary":
            self._send_raw(struct.pack(">BBH", CAM_MAGIC, PKT_P2P_RDY, len(cam.uid_bytes)) + cam.uid_bytes)
        with self._state_lock:
            self.connected = True
            self._connected_at = time.monotonic()
        self._notify_state_change()
        self._last_rx = time.monotonic()
        self._last_alive_tx = time.monotonic()

        ready_thread = threading.Thread(target=self._bootstrap_session, name="pppp-bootstrap", daemon=True)
        ready_thread.start()

        sock.settimeout(0.25)
        while not self._stop.is_set() and not self._reconnect_req.is_set() and self._sock is sock:
            now = time.monotonic()
            if now - self._last_alive_tx >= 5.0:
                self._send_raw(bytes([CAM_MAGIC, PKT_P2P_ALIVE, 0, 0]))
                self._last_alive_tx = now
            if now - self._last_rx > 15.0:
                raise DeviceTimeoutError(
                    "Camera keepalive timeout (no packets for 15s)",
                    code="PROTO_KEEPALIVE_TIMEOUT",
                    details={"camera_ip": cam.ip, "iface": self.iface or ""},
                )

            try:
                raw_data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            decoded_pair = decode_transport_packet(raw_data, self.active_encryption)
            if decoded_pair is None:
                continue
            _, data = decoded_pair
            now_rx = time.monotonic()
            self._last_rx = now_rx
            with self._state_lock:
                self._rx_packets += 1
                self._rx_bytes += len(raw_data)
                self._rx_window.append((now_rx, len(raw_data)))
                cutoff = now_rx - 3.0
                while self._rx_window and self._rx_window[0][0] < cutoff:
                    self._rx_window.popleft()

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
                    with self._state_lock:
                        self._video_packets += 1
                    self._handle_video_drw(ridx, payload)
                elif ch == 2:
                    with self._state_lock:
                        self._audio_packets += 1
                    self._handle_audio_drw(payload)

    def _bootstrap_session(self) -> None:
        try:
            self._rdy_event.wait(timeout=1.5)
            time.sleep(0.1)
            if not self.connected or self._stop.is_set():
                return

            if self.active_protocol == "json":
                self._bootstrap_json_session()
            else:
                self._bootstrap_binary_session()
        except Exception as exc:
            if not self._stop.is_set():
                self._record_error(exc, log_level=logging.WARNING)

    def _bootstrap_json_session(self) -> None:
        uid = self.camera.uid_dashed if self.camera else "?"
        res = self.send_json_cmd(JSON_CMD_CHECK_USER, "check_user", expect_response=True, timeout=3.0)
        if res is None:
            self._record_error(
                AuthenticationError(
                    f"JSON login timed out for {uid} (no check_user reply).",
                    code="AUTH_TIMEOUT",
                    details={"protocol": "json", "camera_uid": uid},
                ),
                log_level=logging.ERROR,
            )
            return
        if res.get("result") != 0:
            self._record_error(
                AuthenticationError(
                    f"JSON authentication failed for {uid} (result={res.get('result')}).",
                    code="AUTH_FAILED",
                    details={"protocol": "json", "camera_uid": uid, "result": res.get("result")},
                ),
                log_level=logging.ERROR,
            )
            return

        with self._state_lock:
            self.logged_in = True
            self._backoff_seconds = _BASE_BACKOFF_SECONDS
        log.info("Logged in (JSON) to %s", uid)
        self._notify_state_change()

        parms = self.send_json_cmd(JSON_CMD_GET_PARMS, "get_parms", expect_response=True, timeout=3.0)
        if parms:
            safe_parms = redact_mapping(parms)
            with self._state_lock:
                self.status = {
                    "firmware": safe_parms.get("sysver") or safe_parms.get("mcuver") or "",
                    "mcu_version": safe_parms.get("mcuver", ""),
                    "sensor": safe_parms.get("sensor", ""),
                    "bat_level_mv": safe_parms.get("batValue"),
                    "bat_status": safe_parms.get("batStatus"),
                    "signal": safe_parms.get("signal"),
                    "rotmir": safe_parms.get("rotmir", 0),
                    "ir_cut": safe_parms.get("icut", 0),
                    "lamp": safe_parms.get("lamp", 0),
                    "raw_json": safe_parms,
                }
            self._notify_state_change()
        if self.auto_stream:
            self.send_json_cmd(JSON_CMD_STREAM, "stream", video=1)
            with self._state_lock:
                self.streaming = True
            self._notify_state_change()

    def _bootstrap_binary_session(self) -> None:
        uid = self.camera.uid_dashed if self.camera else "?"
        cred_payload = struct.pack(
            ">32s128s",
            self.username.encode("utf-8"),
            self._effective_password().encode("utf-8"),
        )
        resp = self.send_binary_cmd(
            CMD_SYSTEM_USER_CHK, cred_payload, dest=0x00FF, expect_ack_cmd=ACK_SYSTEM_USER_CHK, timeout=3.0
        )
        if resp is None:
            self._record_error(
                AuthenticationError(
                    f"Binary login timed out for {uid} (no ACK_SYSTEM_USER_CHK reply).",
                    code="AUTH_TIMEOUT",
                    details={"protocol": "binary", "camera_uid": uid},
                ),
                log_level=logging.ERROR,
            )
            return

        _tok, rdata = resp
        if len(rdata) < 8:
            self._record_error(
                AuthenticationError(
                    f"Binary authentication failed for {uid} (malformed ACK_SYSTEM_USER_CHK length={len(rdata)}).",
                    code="AUTH_FAILED",
                    details={"protocol": "binary", "camera_uid": uid},
                ),
                log_level=logging.ERROR,
            )
            return

        auth_result = struct.unpack_from("<i", rdata, 0)[0]
        if auth_result != 0:
            status_name = describe_binary_ack_status(auth_result)
            self._record_error(
                AuthenticationError(
                    f"Binary authentication failed for {uid} (result={auth_result}, {status_name}).",
                    code="AUTH_FAILED",
                    details={"protocol": "binary", "camera_uid": uid, "result": auth_result, "status": status_name},
                ),
                log_level=logging.ERROR,
            )
            return

        self._ticket = rdata[4:8]
        with self._state_lock:
            self.logged_in = True
            self._backoff_seconds = _BASE_BACKOFF_SECONDS
        log.info("Logged in (binary) to %s", uid)
        self._notify_state_change()

        st = self.send_binary_cmd(CMD_SYSTEM_STATUS_GET, expect_ack_cmd=ACK_SYSTEM_STATUS_GET, timeout=2.5)
        if st:
            parsed_status = parse_dev_status(st[1])
            with self._state_lock:
                self.status = parsed_status
            self._notify_state_change()
        if self.auto_stream:
            if self.resolution != "hd":
                self.set_resolution(self.resolution, wait_ack=True)
            ack = self.send_binary_cmd(
                CMD_PEER_LIVEVIDEO_START, expect_ack_cmd=ACK_PEER_LIVEVIDEO_START, timeout=2.5
            )
            if ack is not None:
                with self._state_lock:
                    self.streaming = True
                self._notify_state_change()
            else:
                log.warning("No ACK_PEER_LIVEVIDEO_START received from %s; awaiting video packets", uid)
        with self._audio_lock:
            if self._audio_clients > 0:
                self.send_binary_cmd(CMD_PEER_LIVEAUDIO_START)
                with self._state_lock:
                    self.audio_streaming = True

    def _handle_cmd_drw(self, payload: bytes) -> None:
        if len(payload) >= 12 and payload[:2] == JSON_START_CMD:
            jlen = struct.unpack_from("<I", payload, 4)[0]
            raw_slice = payload[8 : 8 + jlen] if 0 < jlen <= len(payload) - 8 else payload[8:]
            try:
                obj = json.loads(raw_slice.decode("utf-8", errors="ignore").rstrip("\x00"))
                if isinstance(obj, dict):
                    cmd_id = obj.get("cmd")
                    if isinstance(cmd_id, int):
                        self._resolve_waiter(cmd_id, obj)
            except ValueError:
                log.debug("Ignoring malformed JSON control payload (%d bytes)", len(raw_slice))
            return

        if len(payload) < 12 or payload[:2] != START_CMD:
            return
        _, rcmd, _rlen, _rdest = struct.unpack_from("<2s3H", payload, 0)
        rtok = payload[8:12]
        rdata = xq_decode(payload[12:], 4) if len(payload) > 12 else b""
        self._resolve_waiter(rcmd, (rtok, rdata))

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
            with self._state_lock:
                self._audio_packets += 1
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
            pos = bisect.bisect_left(self._video_boundaries, full_idx)
            if pos == len(self._video_boundaries) or self._video_boundaries[pos] != full_idx:
                self._video_boundaries.insert(pos, full_idx)
        else:
            self._video_chunks[full_idx] = payload

        # Guard against unbounded memory growth if a malformed stream sends no markers
        if len(self._video_chunks) > MAX_PENDING_VIDEO_CHUNKS:
            oldest = sorted(self._video_chunks)[: len(self._video_chunks) - MAX_PENDING_VIDEO_CHUNKS // 2]
            for k in oldest:
                self._video_chunks.pop(k, None)
                self._video_expected_len.pop(k, None)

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
                    fps_val = round((len(self._frame_times) - 1) / span, 1) if span > 0 else 0.0
                else:
                    fps_val = self.fps

                score = compute_motion_score(self._latest_frame, frame)
                motion_triggered = False
                with self._state_lock:
                    self.streaming = True
                    self.fps = fps_val
                    self.last_frame_bytes = len(frame)
                    self.total_frames += 1
                    self._last_frame_at = now
                    self.motion_score = score
                    if score >= self.motion_threshold:
                        ts = time.time()
                        if self.last_motion_at is None or (ts - self.last_motion_at) >= 2.0:
                            self.last_motion_at = ts
                            motion_triggered = True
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
                if motion_triggered or self.total_frames == 1:
                    self._notify_state_change()

                with self._listener_lock:
                    listeners = list(self._frame_listeners)
                for fn in listeners:
                    try:
                        fn(frame)
                    except Exception:
                        log.warning("Frame listener error", exc_info=True)
            else:
                self._last_published_idx = start_idx
                with self._state_lock:
                    self._corrupt_frames += 1

        prune_before = start_idx
        if len(self._video_boundaries) > 4:
            # Count any dropped boundaries that were never published
            evicted = self._video_boundaries[:-3]
            dropped_now = sum(1 for b in evicted if b > self._last_published_idx)
            if dropped_now:
                with self._state_lock:
                    self._dropped_frames += dropped_now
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
                    with self._state_lock:
                        self.audio_streaming = True
                except Exception as exc:
                    log.warning("Failed to start live audio stream: %s", redact_text(str(exc)))
        self._notify_state_change()

    def release_audio(self) -> None:
        with self._audio_lock:
            self._audio_clients = max(0, self._audio_clients - 1)
            if self._audio_clients == 0 and self.connected and self.active_protocol == "binary":
                try:
                    self.send_binary_cmd(CMD_PEER_LIVEAUDIO_STOP)
                except Exception as exc:
                    log.debug("Failed to stop live audio stream: %s", redact_text(str(exc)))
                with self._state_lock:
                    self.audio_streaming = False
        self._notify_state_change()

    def wait_for_audio(self, last_seq: int = 0, timeout: float = 2.0) -> tuple[int, list[bytes]]:
        with self._audio_cond:
            self._audio_cond.wait_for(
                lambda: self._audio_seq > last_seq or self._stop.is_set(),
                timeout=timeout,
            )
            chunks = [data for seq, data in self._audio_chunks if seq > last_seq]
            return self._audio_seq, chunks

    # --- High-level camera controls & telemetry -----------------------------

    def _compute_bitrate_kbps_locked(self, now: float) -> float:
        cutoff = now - 3.0
        while self._rx_window and self._rx_window[0][0] < cutoff:
            self._rx_window.popleft()
        if len(self._rx_window) < 2:
            return 0.0
        span = max(0.25, now - self._rx_window[0][0])
        total_bytes = sum(sz for _ts, sz in self._rx_window)
        return round((total_bytes * 8.0) / (span * 1000.0), 1)

    def get_info(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._state_lock:
            bitrate = self._compute_bitrate_kbps_locked(now)
            uptime_s = round(max(0.0, now - self._started_at), 1)
            session_uptime_s = round(max(0.0, now - self._connected_at), 1) if self._connected_at else 0.0
            last_frame_age = round(max(0.0, now - self._last_frame_at), 1) if self._last_frame_at else None
            return {
                "connected": self.connected,
                "logged_in": self.logged_in,
                "streaming": self.streaming,
                "audio_streaming": self.audio_streaming,
                "audio_codec": self.audio_codec,
                "protocol": self.active_protocol,
                "encryption": self.active_encryption,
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
                "status": dict(self.status),
                "iface": self.iface,
                "telemetry": {
                    "rx_packets": self._rx_packets,
                    "tx_packets": self._tx_packets,
                    "rx_bytes": self._rx_bytes,
                    "tx_bytes": self._tx_bytes,
                    "video_packets": self._video_packets,
                    "audio_packets": self._audio_packets,
                    "dropped_frames": self._dropped_frames,
                    "corrupt_frames": self._corrupt_frames,
                    "reconnect_count": self._reconnect_count,
                    "bitrate_kbps": bitrate,
                    "uptime_seconds": uptime_s,
                    "session_uptime_seconds": session_uptime_s,
                    "last_frame_age_seconds": last_frame_age,
                    "active_stream_clients": self._stream_clients,
                    "active_audio_clients": self._audio_clients,
                },
            }

    def get_diagnostics(
        self,
        recording_status: dict[str, Any] | None = None,
        storage_stats: dict[str, Any] | None = None,
        *,
        redact_uids: bool = False,
    ) -> dict[str, Any]:
        """Return structured runtime diagnostics derived strictly from observed session state."""
        return build_runtime_diagnostics(
            client_info=self.get_info(),
            recent_errors=self.get_recent_errors(),
            recording_status=recording_status,
            storage_stats=storage_stats,
            redact_uids=redact_uids,
        )

    def ptz_move(self, direction: str) -> None:
        key = (direction or "").strip().lower()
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

    def ptz_preset(self, action: str, slot: int) -> None:
        """Save, recall ('goto'), or delete a PTZ preset slot (1..8) on Binary PPPP cameras."""
        if self.active_protocol == "json":
            raise ProtocolError(
                "PTZ presets are only supported on Binary PPPP cameras.",
                code="PROTO_PTZ_PRESET_UNSUPPORTED",
                http_status=400,
            )
        payload = build_ptz_preset_passthrough(action, slot)
        self.send_binary_cmd(CMD_PASSTHROUGH_STRING_PUT, payload)

    def ptz_stop(self) -> None:
        self.ptz_move("stop")

    def ptz_step(self, direction: str, duration: float = 0.3) -> None:
        dur = validate_positive_float(duration, "duration", min_value=0.05, max_value=2.0)
        self.ptz_move(direction)
        if direction.lower() not in ("stop", "center", "original", "up_down", "left_right"):
            time.sleep(dur)
            self.ptz_stop()

    def set_video_param(self, name: str, value: int | str, wait_ack: bool = False) -> None:
        validated = validate_video_param(name, value)
        key = name.strip().lower()
        if key == "resolution":
            self.set_resolution(str(validated), wait_ack=wait_ack)
            return
        if key == "rotate":
            self.set_rotate(str(validated))
            return
        int_val = int(validated)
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
        key = validate_resolution(name)
        with self._state_lock:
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
        key = str(validate_video_param("rotate", mode))
        if self.active_protocol == "json":
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", rotmir=VIDEO_ROTATIONS[key])
            return
        payload = struct.pack("<II", VIDEO_PARAM_IDS["rotate"], VIDEO_ROTATIONS[key])
        self.send_binary_cmd(CMD_PEER_VIDEOPARAM_SET, payload)

    def toggle_white_light(self) -> None:
        if self.active_protocol == "json":
            with self._state_lock:
                cur = int(self.status.get("lamp", 0))
                nxt = 0 if cur else 1
                self.status["lamp"] = nxt
            # Documented JSON command uses camelCase "set_whiteLight" (verified in aiopppp)
            self.send_json_cmd(JSON_CMD_SET_WHITELIGHT, "set_whiteLight", status=nxt)
            return
        self.send_binary_cmd(CMD_PEER_LIGHTFILL_ONOFF)

    def toggle_ir(self) -> None:
        if self.active_protocol == "json":
            with self._state_lock:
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
            return {
                "timestamp": int(now.timestamp()),
                "tz_west_seconds": tz_west,
                "supported": True,
                "synced": True,
            }
        log.info(
            "Clock sync is not supported on JSON PPPP cameras",
            extra={"error_code": "PROTO_CLOCK_UNSUPPORTED", "category": "protocol"},
        )
        return {
            "timestamp": int(now.timestamp()),
            "tz_west_seconds": tz_west,
            "supported": False,
            "synced": False,
        }

    def scan_wifi(self, timeout: float = 6.0) -> list[dict[str, Any]]:
        if self.active_protocol == "json":
            res = self.send_json_cmd(JSON_CMD_SCAN_WIFI, "scan_wifi", expect_response=True, timeout=timeout)
            if not res:
                raise DeviceTimeoutError(
                    "Camera did not reply to JSON Wi-Fi scan",
                    code="PROTO_WIFI_SCAN_TIMEOUT",
                )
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
            with self._state_lock:
                self.streaming = False
            time.sleep(0.2)
        try:
            resp = self.send_binary_cmd(CMD_NET_WIFI_SCAN, expect_ack_cmd=ACK_NET_WIFI_SCAN, timeout=timeout)
            if not resp:
                raise DeviceTimeoutError(
                    "Camera did not reply to Wi-Fi scan request",
                    code="PROTO_WIFI_SCAN_TIMEOUT",
                )
            tok, data = resp
            count = struct.unpack("<I", tok)[0]
            return parse_wifi_scan(count, data)
        finally:
            if was_streaming and self.connected:
                self.send_binary_cmd(CMD_PEER_LIVEVIDEO_START, expect_ack_cmd=ACK_PEER_LIVEVIDEO_START, timeout=2.0)
                with self._state_lock:
                    self.streaming = True

    def provision_wifi(self, ssid: str, password: str, channel: int = 0) -> bool:
        clean_ssid, clean_pwd = validate_wifi_credentials(ssid, password)
        ch = validate_wifi_channel(channel)
        if self.active_protocol == "json":
            res = self.send_json_cmd(
                JSON_CMD_SET_WIFI,
                "set_wifi",
                expect_response=True,
                timeout=4.0,
                ssid=clean_ssid,
                wifipwd=clean_pwd,
            )
            return bool(res)

        if self.streaming:
            self.send_binary_cmd(CMD_PEER_LIVEVIDEO_STOP, expect_ack_cmd=ACK_PEER_LIVEVIDEO_STOP, timeout=1.5)
            with self._state_lock:
                self.streaming = False
            time.sleep(0.2)
        payload = build_wifi_provision_payload(ssid=clean_ssid, password=clean_pwd, channel=ch)
        resp = self.send_binary_cmd(
            CMD_NET_WIFISETTING_SET, payload, expect_ack_cmd=ACK_NET_WIFISETTING_SET, timeout=4.0
        )
        return resp is not None

    def reboot(self) -> None:
        if self.active_protocol == "json":
            self.send_json_cmd(JSON_CMD_DEV_CONTROL, "dev_control", reboot=1)
            return
        self.send_binary_cmd(CMD_SYSTEM_REBOOT)
