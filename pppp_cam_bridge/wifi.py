"""Zero-downtime dual-STA Linux Wi-Fi bridge manager.

Creates a secondary virtual managed interface (e.g., ``wlan_cam``) on an
existing wireless PHY that supports multi-channel STA+STA concurrency,
marks it unmanaged in NetworkManager so the primary internet connection is
never touched, associates with an open camera AP, and acquires a DHCP address
via raw sockets without modifying the default route or ``/etc/resolv.conf``.
"""

from __future__ import annotations

import ipaddress
import os
import random
import re
import socket
import struct
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .config import validate_bssid, validate_freq_mhz, validate_iface_name
from .errors import BridgePermissionError, DeviceTimeoutError, WifiBridgeError

CAMERA_PREFIXES = (
    "PTZA",
    "PTZD",
    "PTZ",
    "FTYC",
    "FTZ",
    "DGOK",
    "DGOA",
    "DGB",
    "BATE",
    "TBAT",
    "ACCQ",
    "IPC",
    "CAM",
    "MV",
    "GW_",
)

NM_RUNTIME_CONF_DIR = Path("/run/NetworkManager/conf.d")


@dataclass
class WifiNetwork:
    in_use: bool
    ssid: str
    bssid: str
    security: str
    signal: int
    channel: int
    freq_mhz: int
    likely_camera: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, text=True, capture_output=True, check=check)
    except FileNotFoundError as exc:
        binary = cmd[0] if cmd else "<unknown>"
        raise WifiBridgeError(
            f"Required binary '{binary}' not found on PATH.",
            code="SYS_BINARY_MISSING",
            category="system",
            remediation=f"Install the system package providing `{binary}` (`iw`, `iproute2`, or `network-manager`).",
            details={"binary": binary},
        ) from exc


def _unescape_nmcli_fields(line: str) -> list[str]:
    """Split a terse ``nmcli -t`` line while honoring ``\\:`` escapes."""
    fields: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    fields.append("".join(buf))
    return fields


def channel_to_freq_mhz(channel: int) -> int:
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if channel == 14:
        return 2484
    if 36 <= channel <= 177:
        return 5000 + channel * 5
    return 2412


def parse_nmcli_wifi_list(stdout: str, open_only: bool = False) -> list[WifiNetwork]:
    """Parse ``nmcli -t -f IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ dev wifi list`` output."""
    results: list[WifiNetwork] = []
    for raw in stdout.splitlines():
        if not raw.strip():
            continue
        parts = _unescape_nmcli_fields(raw)
        if len(parts) < 7:
            continue
        in_use = parts[0].strip() == "*"
        ssid = parts[1].strip()
        bssid = parts[2].strip()
        security = parts[3].strip()
        try:
            signal = int(parts[4].strip() or "0")
        except ValueError:
            signal = 0
        try:
            channel = int(parts[5].strip() or "0")
        except ValueError:
            channel = 0
        freq_match = re.search(r"(\d+)", parts[6])
        freq_mhz = int(freq_match.group(1)) if freq_match else channel_to_freq_mhz(channel)

        is_open = security in ("", "--")
        if open_only and not is_open:
            continue

        upper = ssid.upper()
        likely_cam = bool(
            is_open
            and (
                any(upper.startswith(p) for p in CAMERA_PREFIXES)
                or re.fullmatch(r"[A-Z]{3,4}\d{6}[A-Z]{5}", upper)
            )
        )
        results.append(
            WifiNetwork(
                in_use=in_use,
                ssid=ssid,
                bssid=bssid,
                security=security or "OPEN",
                signal=signal,
                channel=channel,
                freq_mhz=freq_mhz,
                likely_camera=likely_cam,
            )
        )

    results.sort(key=lambda n: (not n.likely_camera, n.security != "OPEN", -n.signal))
    return results


def scan_wifi(open_only: bool = False, rescan: bool = True) -> list[WifiNetwork]:
    """Scan nearby Wi-Fi networks using NetworkManager (non-disruptive)."""
    cmd = [
        "nmcli",
        "-t",
        "-f",
        "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ",
        "dev",
        "wifi",
        "list",
    ]
    if rescan:
        cmd.extend(["--rescan", "yes"])
    res = _run(cmd, check=False)
    if res.returncode != 0:
        raise WifiBridgeError(
            f"nmcli scan failed: {res.stderr.strip() or f'exit code {res.returncode}'}",
            code="WIFI_SCAN_FAILED",
            remediation="Ensure NetworkManager is running and your Wi-Fi radio is enabled (`nmcli radio wifi`).",
        )
    return parse_nmcli_wifi_list(res.stdout, open_only=open_only)


def parse_primary_wifi_info(iw_dev_stdout: str) -> dict[str, str]:
    """Parse ``iw dev`` output to find the active primary Wi-Fi interface, its PHY, and MAC."""
    current_phy = "phy0"
    selected_phy = ""
    iface = ""
    mac = ""
    ssid = ""
    fallback: tuple[str, str, str] | None = None

    cur_iface = ""
    cur_mac = ""
    cur_ssid = ""

    def flush() -> None:
        nonlocal selected_phy, iface, mac, ssid, fallback
        if cur_iface:
            if fallback is None:
                fallback = (current_phy, cur_iface, cur_mac or "02:00:00:ca:fe:01")
            if cur_ssid and not iface:
                selected_phy, iface, mac, ssid = current_phy, cur_iface, cur_mac, cur_ssid

    for line in iw_dev_stdout.splitlines():
        s = line.strip()
        if s.startswith("phy#"):
            flush()
            current_phy = "phy" + s.split("#", 1)[1].strip()
            cur_iface = cur_mac = cur_ssid = ""
        elif s.startswith("Interface "):
            flush()
            cur_iface = s.split()[1]
            cur_mac = cur_ssid = ""
        elif s.startswith("addr "):
            cur_mac = s.split()[1]
        elif s.startswith("ssid "):
            cur_ssid = s.split(" ", 1)[1]
    flush()

    if not iface:
        if fallback is None:
            raise WifiBridgeError(
                "No wireless interface found via `iw dev`.",
                code="WIFI_NO_INTERFACE",
                remediation="Verify a Linux nl80211 Wi-Fi adapter is present and enabled.",
            )
        selected_phy, iface, mac = fallback

    return {"phy": selected_phy or "phy0", "iface": iface, "mac": mac or "02:00:00:ca:fe:01", "ssid": ssid}


def get_primary_wifi_info() -> dict[str, str]:
    """Return the active primary Wi-Fi interface, its PHY, and MAC."""
    res = _run(["iw", "dev"], check=False)
    if res.returncode != 0:
        raise WifiBridgeError(
            f"`iw dev` failed: {res.stderr.strip() or f'exit code {res.returncode}'}",
            code="WIFI_NO_INTERFACE",
        )
    return parse_primary_wifi_info(res.stdout)


def parse_dual_sta_support(iw_list_stdout: str) -> tuple[bool, str]:
    """Parse ``iw list`` output for >=2 managed interfaces & >=2 channels."""
    in_combos = False
    blocks: list[str] = []
    current: list[str] = []
    for line in iw_list_stdout.splitlines():
        if "valid interface combinations:" in line:
            in_combos = True
            continue
        if in_combos:
            if line and not line.startswith(("\t", " ")):
                break
            stripped = line.strip()
            if stripped.startswith("*"):
                if current:
                    blocks.append(" ".join(current))
                current = [stripped]
            elif stripped and current:
                current.append(stripped)
            elif stripped == "interface combinations are not supported":
                return False, "Interface combinations are not supported by this wireless driver."
    if current:
        blocks.append(" ".join(current))

    for block in blocks:
        m_sta = re.search(r"#\{\s*managed\s*\}\s*<=\s*(\d+)", block)
        m_ch = re.search(r"#channels\s*<=\s*(\d+)", block)
        if m_sta and int(m_sta.group(1)) >= 2:
            ch = int(m_ch.group(1)) if m_ch else 1
            if ch >= 2:
                return True, f"Supported (managed<={m_sta.group(1)}, channels<={ch})"
    return False, "Wireless driver did not advertise managed<=2 with #channels<=2."


def check_dual_sta_support() -> tuple[bool, str]:
    """Check whether the wireless adapter supports >=2 managed interfaces & >=2 channels."""
    try:
        res = _run(["iw", "list"], check=False)
    except WifiBridgeError as exc:
        return False, exc.message
    if res.returncode != 0:
        return False, "Unable to query `iw list`."
    return parse_dual_sta_support(res.stdout)


def derive_local_mac(base_mac: str) -> str:
    """Derive a distinct locally-administered unicast MAC from ``base_mac``."""
    octets = [int(x, 16) for x in base_mac.split(":")]
    if len(octets) != 6:
        raise ValueError(f"Invalid MAC address: {base_mac!r}")
    octets[0] = (octets[0] | 0x02) & 0xFE
    octets[5] = (octets[5] + 1) & 0xFF
    return ":".join(f"{b:02x}" for b in octets)


def get_iface_state(iface: str) -> dict[str, Any]:
    """Return link SSID, IPv4, MAC, and existence for ``iface``."""
    safe_iface = validate_iface_name(iface)
    net_dir = Path("/sys/class/net") / safe_iface
    if not net_dir.exists():
        return {"exists": False, "connected": False, "iface": safe_iface}

    try:
        mac = (net_dir / "address").read_text(encoding="utf-8").strip()
    except OSError:
        mac = ""

    try:
        link_out = _run(["iw", "dev", safe_iface, "link"], check=False).stdout
    except WifiBridgeError:
        link_out = ""

    connected = "Connected to " in link_out
    ssid = ""
    bssid = ""
    freq = 0
    if connected:
        m_b = re.search(r"Connected to ([0-9a-f:]{17})", link_out, re.I)
        m_s = re.search(r"SSID:\s*(.+)", link_out)
        m_f = re.search(r"freq:\s*(\d+)", link_out)
        bssid = m_b.group(1) if m_b else ""
        ssid = m_s.group(1).strip() if m_s else ""
        freq = int(m_f.group(1)) if m_f else 0

    try:
        ip_out = _run(["ip", "-4", "-brief", "addr", "show", "dev", safe_iface], check=False).stdout
    except WifiBridgeError:
        ip_out = ""

    m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)/(\d+)", ip_out)
    ip_addr = m_ip.group(1) if m_ip else ""
    prefix = int(m_ip.group(2)) if m_ip else 0

    gateway = ""
    if ip_addr and 0 < prefix <= 32:
        net = ipaddress.IPv4Network(f"{ip_addr}/{prefix}", strict=False)
        first_host = next(net.hosts(), None)
        gateway = str(first_host) if first_host is not None else ip_addr

    return {
        "exists": True,
        "connected": connected,
        "iface": safe_iface,
        "mac": mac,
        "ssid": ssid,
        "bssid": bssid,
        "freq_mhz": freq,
        "ip": ip_addr,
        "prefix": prefix,
        "camera_ip": gateway,
    }


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def parse_dhcp_packet(dhcp: bytes, xid: int, src_ip: str) -> tuple[int, dict[str, Any]] | None:
    """Safely parse a DHCP reply payload with strict bounds checking."""
    if len(dhcp) < 240 or struct.unpack_from("!I", dhcp, 4)[0] != xid:
        return None
    yiaddr = socket.inet_ntoa(dhcp[16:20])
    siaddr = socket.inet_ntoa(dhcp[20:24])

    opts: dict[int, bytes] = {}
    idx = 240
    while idx < len(dhcp):
        code = dhcp[idx]
        if code == 255:
            break
        if code == 0:
            idx += 1
            continue
        if idx + 1 >= len(dhcp):
            break
        length = dhcp[idx + 1]
        if idx + 2 + length > len(dhcp):
            break
        opts[code] = dhcp[idx + 2 : idx + 2 + length]
        idx += 2 + length

    opt_type = opts.get(53, b"")
    if not opt_type:
        return None
    mtype = opt_type[0]

    opt_mask = opts.get(1, b"")
    mask = socket.inet_ntoa(opt_mask) if len(opt_mask) == 4 else "255.255.255.0"

    opt_router = opts.get(3, b"")
    if len(opt_router) >= 4:
        router = socket.inet_ntoa(opt_router[:4])
    else:
        router = siaddr if siaddr != "0.0.0.0" else src_ip

    opt_srv = opts.get(54, b"")
    srv = socket.inet_ntoa(opt_srv) if len(opt_srv) == 4 else src_ip

    try:
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        mask = "255.255.255.0"
        prefix = 24

    return mtype, {
        "ip": yiaddr,
        "mask": mask,
        "prefix": prefix,
        "camera_ip": router,
        "dhcp_server": srv,
    }


def dhcp_lease_raw(iface: str, mac_str: str, timeout: float = 8.0) -> dict[str, Any]:
    """Perform a raw AF_PACKET DHCP Discover/Request without altering routes or DNS."""
    safe_iface = validate_iface_name(iface)
    mac = bytes.fromhex(mac_str.replace(":", ""))
    xid = random.randint(1, 0xFFFFFFFF)

    def build(msg_type: int, req_ip: str | None = None, srv_ip: str | None = None) -> bytes:
        bootp = bytearray(236)
        bootp[0] = 1  # BOOTREQUEST
        bootp[1] = 1  # Ethernet
        bootp[2] = 6
        struct.pack_into("!I", bootp, 4, xid)
        struct.pack_into("!H", bootp, 10, 0x8000)  # broadcast flag
        bootp[28:34] = mac
        opts = bytearray(b"\x63\x82\x53\x63")
        opts += bytes([53, 1, msg_type])
        opts += bytes([61, 7, 1]) + mac
        if req_ip:
            opts += bytes([50, 4]) + socket.inet_aton(req_ip)
        if srv_ip:
            opts += bytes([54, 4]) + socket.inet_aton(srv_ip)
        opts += bytes([55, 4, 1, 3, 6, 51, 255])
        payload = bytes(bootp + opts)
        udp_len = 8 + len(payload)
        udp = struct.pack("!HHHH", 68, 67, udp_len, 0)
        ip_len = 20 + udp_len
        ip_hdr = bytearray(
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0x2244, 0, 64, 17, 0, b"\x00" * 4, b"\xff" * 4)
        )
        struct.pack_into("!H", ip_hdr, 10, _ip_checksum(bytes(ip_hdr)))
        eth = b"\xff" * 6 + mac + b"\x08\x00"
        return eth + bytes(ip_hdr) + udp + payload

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        sock.bind((safe_iface, 0))
        sock.settimeout(1.5)
        offer: dict[str, Any] | None = None
        deadline = time.monotonic() + timeout
        sock.send(build(1))
        while time.monotonic() < deadline:
            try:
                frame = sock.recv(4096)
            except socket.timeout:
                if offer:
                    break  # Many lwIP camera DHCP servers reply with OFFER and accept the offered IP immediately
                sock.send(build(1))
                continue
            if len(frame) < 42 or struct.unpack_from("!H", frame, 12)[0] != 0x0800:
                continue
            if frame[23] != 17:
                continue
            ihl = (frame[14] & 0x0F) * 4
            if len(frame) < 14 + ihl + 8:
                continue
            sport, dport = struct.unpack_from("!HH", frame, 14 + ihl)
            if sport != 67 or dport != 68:
                continue
            src_ip = socket.inet_ntoa(frame[26:30])
            parsed = parse_dhcp_packet(frame[14 + ihl + 8 :], xid=xid, src_ip=src_ip)
            if parsed is None:
                continue
            mtype, lease_info = parsed
            if mtype == 2 and not offer:
                offer = lease_info
                sock.send(build(3, lease_info["ip"], lease_info["dhcp_server"]))
                sock.settimeout(1.2)
            elif mtype == 5:
                return lease_info
    finally:
        sock.close()

    if offer:
        return offer
    raise DeviceTimeoutError(
        f"No DHCP offer received on {safe_iface} within {timeout:.1f}s",
        code="WIFI_DHCP_TIMEOUT",
        category="wifi",
        details={"iface": safe_iface, "timeout": timeout},
    )


def _require_root() -> None:
    if os.geteuid() != 0:
        raise BridgePermissionError(
            "Creating/managing a virtual Wi-Fi interface requires root privileges (run with sudo).",
            code="PRIVILEGE_REQUIRED",
        )


def ensure_nm_unmanaged(iface: str) -> Path:
    """Ensure NetworkManager ignores ``iface`` at runtime without touching permanent config."""
    safe_iface = validate_iface_name(iface)
    _require_root()
    NM_RUNTIME_CONF_DIR.mkdir(parents=True, exist_ok=True)
    conf_path = NM_RUNTIME_CONF_DIR / f"99-unmanaged-{safe_iface}.conf"
    conf_path.write_text(f"[keyfile]\nunmanaged-devices=interface-name:{safe_iface}\n", encoding="utf-8")
    _run(["nmcli", "general", "reload", "conf"], check=False)
    return conf_path


def _subnet_overlaps_other_ifaces(iface: str, ip_addr: str, prefix: int) -> bool:
    target = ipaddress.IPv4Network(f"{ip_addr}/{prefix}", strict=False)
    out = _run(["ip", "-4", "-brief", "addr"], check=False).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] == iface:
            continue
        for token in parts[2:]:
            if "/" in token:
                try:
                    other = ipaddress.IPv4Network(token, strict=False)
                    if target.overlaps(other):
                        return True
                except ValueError:
                    pass
    return False


def wifi_up(
    ssid: str | None = None,
    iface: str = "wlan_cam",
    bssid: str | None = None,
    freq_mhz: int | None = None,
) -> dict[str, Any]:
    """Bring up a secondary virtual Wi-Fi interface and connect to the camera AP."""
    safe_iface = validate_iface_name(iface)
    clean_bssid = validate_bssid(bssid)
    clean_freq = validate_freq_mhz(freq_mhz)

    state = get_iface_state(safe_iface)
    if state.get("connected") and state.get("ip") and (ssid is None or state.get("ssid") == ssid):
        return {**state, "reused": True}

    _require_root()
    ok, msg = check_dual_sta_support()
    if not ok:
        raise WifiBridgeError(
            f"Adapter cannot keep internet while bridging: {msg}",
            code="WIFI_NO_DUAL_STA",
            remediation="Use a dual-STA capable Wi-Fi adapter, a secondary USB Wi-Fi dongle, or connect over home LAN.",
        )

    primary = get_primary_wifi_info()

    # Resolve target AP if not fully specified
    if not ssid or not clean_freq or not clean_bssid:
        nets = scan_wifi(open_only=True, rescan=True)
        target: WifiNetwork | None = None
        if ssid:
            for n in nets:
                if n.ssid == ssid:
                    target = n
                    break
        else:
            for n in nets:
                if n.likely_camera:
                    target = n
                    break
            if not target and nets:
                target = nets[0]
        if not target:
            raise WifiBridgeError(
                f"Could not find open camera AP{f' {ssid!r}' if ssid else ''} in nearby Wi-Fi scan.",
                code="WIFI_ASSOC_FAILED",
                remediation="Ensure the camera is powered on in open AP mode or pass --ssid explicitly.",
            )
        ssid = target.ssid
        clean_bssid = clean_bssid or target.bssid
        clean_freq = clean_freq or target.freq_mhz

    ensure_nm_unmanaged(safe_iface)

    net_dir = Path("/sys/class/net") / safe_iface
    if not net_dir.exists():
        cam_mac = derive_local_mac(primary["mac"])
        _run(["iw", "phy", primary["phy"], "interface", "add", safe_iface, "type", "managed", "addr", cam_mac])
        time.sleep(0.5)
    else:
        cam_mac = (net_dir / "address").read_text(encoding="utf-8").strip()
        _run(["iw", "dev", safe_iface, "disconnect"], check=False)

    _run(["ip", "link", "set", safe_iface, "up"])
    connect_cmd = ["iw", "dev", safe_iface, "connect", "-w", ssid]
    if clean_freq:
        connect_cmd.append(str(clean_freq))
    if clean_bssid:
        connect_cmd.append(clean_bssid)
    connected = False
    last_out = ""
    for _attempt in range(3):
        res = _run(connect_cmd, check=False)
        last_out = (res.stderr or res.stdout).strip()
        if get_iface_state(safe_iface).get("connected"):
            connected = True
            break
        time.sleep(0.8)
    if not connected:
        raise WifiBridgeError(
            f"Failed to associate {safe_iface} with {ssid}: {last_out or 'timed out'}",
            code="WIFI_ASSOC_FAILED",
            details={"iface": safe_iface, "ssid": ssid},
        )

    used_dhcp = True
    try:
        lease = dhcp_lease_raw(safe_iface, cam_mac, timeout=6.0)
        ip_addr = lease["ip"]
        prefix = lease["prefix"]
        cam_gateway = lease["camera_ip"]
    except TimeoutError:
        used_dhcp = False
        ip_addr = "192.168.238.100"
        prefix = 24
        cam_gateway = "192.168.238.1"

    overlaps = _subnet_overlaps_other_ifaces(safe_iface, ip_addr, prefix)
    _run(["ip", "-4", "addr", "flush", "dev", safe_iface], check=False)
    addr_cmd = ["ip", "addr", "add", f"{ip_addr}/{prefix}", "dev", safe_iface]
    if overlaps:
        addr_cmd.append("noprefixroute")
    _run(addr_cmd)

    final_state = get_iface_state(safe_iface)
    final_state["camera_ip"] = cam_gateway
    final_state["dhcp"] = used_dhcp
    final_state["primary_iface"] = primary["iface"]
    final_state["primary_ssid"] = primary["ssid"]
    final_state["subnet_overlap"] = overlaps
    final_state["reused"] = False
    return final_state


def wifi_down(iface: str = "wlan_cam") -> dict[str, Any]:
    """Tear down the virtual camera Wi-Fi interface and runtime NM rule."""
    safe_iface = validate_iface_name(iface)
    _require_root()
    removed_iface = False
    if (Path("/sys/class/net") / safe_iface).exists():
        _run(["iw", "dev", safe_iface, "disconnect"], check=False)
        _run(["ip", "link", "set", safe_iface, "down"], check=False)
        _run(["iw", "dev", safe_iface, "del"], check=False)
        removed_iface = True

    conf_path = NM_RUNTIME_CONF_DIR / f"99-unmanaged-{safe_iface}.conf"
    removed_conf = False
    if conf_path.exists():
        conf_path.unlink()
        removed_conf = True
        _run(["nmcli", "general", "reload", "conf"], check=False)

    return {"iface": safe_iface, "removed_iface": removed_iface, "removed_nm_conf": removed_conf}


def get_lan_broadcast_targets() -> list[dict[str, str]]:
    """Return active non-loopback, non-container IPv4 interfaces and subnet broadcast addresses."""
    try:
        out = _run(["ip", "-4", "-o", "addr", "show", "scope", "global"], check=False).stdout
    except WifiBridgeError:
        return []
    targets: list[dict[str, str]] = []
    skip_prefixes = ("docker", "br-", "veth", "virbr", "tailscale", "wg", "tun", "podman", "cni")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1]
        if any(iface.startswith(p) for p in skip_prefixes):
            continue
        cidr = parts[3]
        if "/" not in cidr:
            continue
        try:
            iface_ip = ipaddress.IPv4Interface(cidr)
        except ValueError:
            continue
        net = iface_ip.network
        if net.prefixlen >= 31:
            continue
        first_host = next(net.hosts(), None)
        if first_host is None:
            continue
        targets.append(
            {
                "iface": iface,
                "ip": str(iface_ip.ip),
                "broadcast": str(net.broadcast_address),
                "gateway_guess": str(first_host),
                "network": str(net),
            }
        )
    # Prefer dedicated virtual bridge first if connected, then Wi-Fi/Ethernet
    targets.sort(key=lambda t: (0 if "cam" in t["iface"] else 1, t["iface"]))
    return targets


def get_host_lan_ip() -> str:
    """Return the primary LAN IPv4 address of this host (for mobile browser access URLs)."""
    for target in get_lan_broadcast_targets():
        if "cam" not in target["iface"]:
            return target["ip"]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return "127.0.0.1"
