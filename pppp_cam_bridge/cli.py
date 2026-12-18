"""Command-line interface for pppp-cam-bridge."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import subprocess
import sys
import time
import webbrowser

from . import __version__
from .pppp import PpppCameraClient, discover_camera
from .server import run_server
from .wifi import check_dual_sta_support, get_iface_state, scan_wifi, wifi_down, wifi_up


def _cmd_scan(args: argparse.Namespace) -> int:
    nets = scan_wifi(open_only=not args.all, rescan=not args.no_rescan)
    if args.json:
        print(json.dumps([n.to_dict() for n in nets], indent=2))
        return 0
    if not nets:
        print("No matching Wi-Fi networks found.")
        return 1
    print(f"{'CAM?':<5} {'SSID':<24} {'SEC':<10} {'SIG':>4} {'CH':>3} {'FREQ':>5}  BSSID")
    print("-" * 74)
    for n in nets:
        mark = "YES" if n.likely_camera else ""
        print(f"{mark:<5} {n.ssid:<24} {n.security:<10} {n.signal:>3}% {n.channel:>3} {n.freq_mhz:>5}  {n.bssid}")
    return 0


def _cmd_wifi_up(args: argparse.Namespace) -> int:
    state = wifi_up(ssid=args.ssid, iface=args.iface, bssid=args.bssid, freq_mhz=args.freq)
    if args.json:
        print(json.dumps(state, indent=2))
    else:
        print(f"Interface : {state['iface']} ({'reused' if state.get('reused') else 'created'})")
        print(f"Camera AP : {state['ssid']} ({state['bssid']}, {state['freq_mhz']} MHz)")
        print(f"Local IP  : {state['ip']}/{state['prefix']}")
        print(f"Camera IP : {state['camera_ip']}")
        if state.get("primary_iface"):
            print(f"Internet  : untouched on {state['primary_iface']} ({state.get('primary_ssid', '')})")
    return 0


def _cmd_wifi_down(args: argparse.Namespace) -> int:
    res = wifi_down(iface=args.iface)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Cleaned up {res['iface']} (iface_removed={res['removed_iface']}, nm_conf_removed={res['removed_nm_conf']})")
    return 0


def _resolve_target(args: argparse.Namespace) -> tuple[str, str | None]:
    iface: str | None = args.iface
    cam_ip: str = args.camera_ip
    if iface and not cam_ip:
        st = get_iface_state(iface)
        if st.get("connected") and st.get("camera_ip"):
            cam_ip = st["camera_ip"]
    if not cam_ip:
        cam_ip = "192.168.238.1"
    return cam_ip, iface


def _cmd_info(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        resolution="hd",
        auto_stream=False,
    )
    client.start()
    try:
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            if client.camera and client.logged_in and client.status:
                break
            time.sleep(0.15)
        info = client.get_info()
    finally:
        client.stop()

    if args.json:
        print(json.dumps(info, indent=2))
        return 0 if info.get("camera") else 1

    cam = info.get("camera")
    if not cam:
        print(f"Could not discover PPPP camera at {cam_ip}:32108 ({info.get('last_error')})", file=sys.stderr)
        return 1
    print(f"Device ID (dashed)  : {cam['uid_dashed']}")
    print(f"Device ID (compact) : {cam['uid_compact']}")
    print(f"Camera Endpoint     : {cam['ip']}:{cam['port']}")
    print(f"Authenticated       : {info['logged_in']} ({args.user})")
    st = info.get("status") or {}
    if st.get("firmware"):
        print(f"Firmware            : {st['firmware']}")
    if st.get("mac") and st["mac"] != "00:00:00:00:00:00":
        print(f"MAC                 : {st['mac']}")
    return 0


def _cmd_pair(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        auto_stream=False,
    )
    client.start()
    try:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not client.logged_in:
            time.sleep(0.15)
        if not client.logged_in:
            print("Failed to log in to camera before provisioning.", file=sys.stderr)
            return 1
        channel = args.channel
        if channel == 0:
            try:
                nets = client.scan_wifi(timeout=4.0)
                for n in nets:
                    if n["ssid"] == args.ssid:
                        channel = n["channel"]
                        break
            except Exception:
                pass
        acked = client.provision_wifi(ssid=args.ssid, password=args.wifi_password, channel=channel)
        print(f"Provisioned SSID={args.ssid!r} (channel={channel}, acked={acked}). Camera should join your router.")
        return 0
    finally:
        client.stop()


def _cmd_serve(args: argparse.Namespace) -> int:
    iface = args.iface
    cam_ip = args.camera_ip
    target_ssid = args.ssid

    def _ensure_wifi_bridge() -> str | None:
        if not (args.auto_wifi and iface):
            return None
        st = get_iface_state(iface)
        if st.get("connected") and st.get("ip"):
            return st.get("camera_ip") or cam_ip or "192.168.238.1"
        try:
            st = wifi_up(ssid=target_ssid, iface=iface)
            return st.get("camera_ip") or cam_ip or "192.168.238.1"
        except Exception as exc:
            logging.getLogger("pppp_cam_bridge.wifi").warning("Auto-WiFi reconnect pending: %s", exc)
            return None

    if args.auto_wifi and iface:
        st = get_iface_state(iface)
        if st.get("connected") and st.get("ssid") and not target_ssid:
            target_ssid = st["ssid"]
        if not (st.get("connected") and st.get("ip")):
            try:
                st = wifi_up(ssid=target_ssid, iface=iface)
                target_ssid = st.get("ssid") or target_ssid
            except Exception as exc:
                logging.getLogger("pppp_cam_bridge.wifi").warning("Initial auto-WiFi pending: %s", exc)
        if not cam_ip:
            cam_ip = st.get("camera_ip") or "192.168.238.1"
    else:
        cam_ip, iface = _resolve_target(args)

    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        resolution=args.resolution,
        on_before_connect=_ensure_wifi_bridge if (args.auto_wifi and iface) else None,
    )
    client.start()
    srv = run_server(client, host=args.host, port=args.port)
    url = f"http://{args.host}:{args.port}/"
    print(f"PPPP Cam Bridge listening at {url} (camera={cam_ip}, iface={iface or 'default'})", flush=True)

    if args.open:
        try:
            subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            webbrowser.open(url)

    def _handle_sig(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        srv.shutdown()
        srv.server_close()
        client.stop()
    return 0


def _cmd_check(_args: argparse.Namespace) -> int:
    ok, msg = check_dual_sta_support()
    print(f"Dual-STA support: {'YES' if ok else 'NO'} — {msg}")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pppp-cam-bridge",
        description="Zero-downtime dual-Wi-Fi bridge, firewall-safe discovery, and browser viewer for PPPP IP cameras.",
    )
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Check if your Wi-Fi adapter supports dual-STA concurrency")
    p_check.set_defaults(func=_cmd_check)

    p_scan = sub.add_parser("scan", help="Scan nearby open Wi-Fi networks for camera hotspots")
    p_scan.add_argument("--all", action="store_true", help="Show encrypted networks too")
    p_scan.add_argument("--no-rescan", action="store_true", help="Use cached scan results")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")
    p_scan.set_defaults(func=_cmd_scan)

    p_up = sub.add_parser("wifi-up", help="Connect a secondary virtual Wi-Fi interface to the camera without losing internet")
    p_up.add_argument("--ssid", default=None, help="Camera AP SSID (auto-detects likely camera AP if omitted)")
    p_up.add_argument("--bssid", default=None, help="Optional AP BSSID")
    p_up.add_argument("--freq", type=int, default=None, help="Optional frequency in MHz")
    p_up.add_argument("--iface", default="wlan_cam", help="Virtual interface name (default: wlan_cam)")
    p_up.add_argument("--json", action="store_true", help="Output JSON")
    p_up.set_defaults(func=_cmd_wifi_up)

    p_down = sub.add_parser("wifi-down", help="Remove the virtual camera Wi-Fi interface and runtime NM config")
    p_down.add_argument("--iface", default="wlan_cam", help="Virtual interface name (default: wlan_cam)")
    p_down.add_argument("--json", action="store_true", help="Output JSON")
    p_down.set_defaults(func=_cmd_wifi_down)

    p_info = sub.add_parser("info", help="Discover camera, log in, and print verified Device ID and firmware")
    p_info.add_argument("--camera-ip", default="", help="Camera IP (default: auto from iface or 192.168.238.1)")
    p_info.add_argument("--iface", default="wlan_cam", help="Interface to bind (empty for default routing)")
    p_info.add_argument("-u", "--user", default="admin", help="Camera username (default: admin)")
    p_info.add_argument("-p", "--password", default="admin", help="Camera password (default: admin)")
    p_info.add_argument("--timeout", type=float, default=10.0, help="Discovery/login timeout seconds")
    p_info.add_argument("--json", action="store_true", help="Output JSON")
    p_info.set_defaults(func=_cmd_info)

    p_pair = sub.add_parser("pair", help="Provision the camera onto your 2.4 GHz home Wi-Fi (no cloud app)")
    p_pair.add_argument("--ssid", required=True, help="Target 2.4 GHz home Wi-Fi SSID")
    p_pair.add_argument("--wifi-password", required=True, help="Target Wi-Fi password")
    p_pair.add_argument("--channel", type=int, default=0, help="Target Wi-Fi channel (auto-scanned if 0)")
    p_pair.add_argument("--camera-ip", default="", help="Camera IP")
    p_pair.add_argument("--iface", default="wlan_cam", help="Interface to bind")
    p_pair.add_argument("-u", "--user", default="admin")
    p_pair.add_argument("-p", "--password", default="admin")
    p_pair.set_defaults(func=_cmd_pair)

    p_serve = sub.add_parser("serve", help="Start live MJPEG browser dashboard and PTZ/Wi-Fi control server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=4000, help="Listen port (default: 4000)")
    p_serve.add_argument("--camera-ip", default="", help="Camera IP (auto-detected from iface if omitted)")
    p_serve.add_argument("--iface", default="wlan_cam", help="Interface to bind (empty for LAN camera)")
    p_serve.add_argument("--auto-wifi", action="store_true", help="Automatically run wifi-up if iface is not connected")
    p_serve.add_argument("--ssid", default=None, help="Camera AP SSID for --auto-wifi")
    p_serve.add_argument("-u", "--user", default="admin")
    p_serve.add_argument("-p", "--password", default="admin")
    p_serve.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_serve.add_argument("--open", action="store_true", help="Open dashboard in default browser")
    p_serve.set_defaults(func=_cmd_serve)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    return args.func(args)
