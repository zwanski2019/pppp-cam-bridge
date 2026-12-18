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
from pathlib import Path

from . import __version__
from .pppp import DiscoveredCamera, PpppCameraClient, discover_all_cameras
from .qr import render_qr_terminal
from .recorder import MediaStore
from .server import run_server
from .wifi import (
    check_dual_sta_support,
    get_host_lan_ip,
    get_iface_state,
    get_lan_broadcast_targets,
    scan_wifi,
    wifi_down,
    wifi_up,
)


def _auto_find_cameras(timeout: float = 2.0, iface: str | None = None) -> list[DiscoveredCamera]:
    """Probe active LAN and bridge interfaces to find all reachable PPPP cameras."""
    found: dict[str, DiscoveredCamera] = {}
    targets = get_lan_broadcast_targets()
    if iface:
        targets = [t for t in targets if t["iface"] == iface] or [
            {"iface": iface, "broadcast": "255.255.255.255", "gateway_guess": "192.168.238.1"}
        ]
    for t in targets:
        target_ip = t["gateway_guess"] if "cam" in t["iface"] else t["broadcast"]
        try:
            cams = discover_all_cameras(target_ip=target_ip, iface=t["iface"], timeout=timeout)
            for c in cams:
                found[c.uid_dashed] = c
        except OSError:
            continue
    return list(found.values())


def _resolve_target(args: argparse.Namespace) -> tuple[str, str | None]:
    iface: str | None = args.iface or None
    cam_ip: str = (args.camera_ip or "").strip()

    if cam_ip and cam_ip.lower() != "auto":
        return cam_ip, iface

    # Auto-detect active camera across LAN + virtual bridge interfaces
    if iface:
        st = get_iface_state(iface)
        if st.get("connected") and st.get("camera_ip") and "cam" in iface:
            return st["camera_ip"], iface

    cams = _auto_find_cameras(timeout=1.8, iface=iface)
    if cams:
        return cams[0].ip, cams[0].iface or iface

    targets = get_lan_broadcast_targets()
    if targets:
        t = targets[0]
        return (t["gateway_guess"] if "cam" in t["iface"] else t["broadcast"]), t["iface"]
    return "192.168.238.1", iface


def _cmd_check(_args: argparse.Namespace) -> int:
    ok, msg = check_dual_sta_support()
    print(f"Dual-STA support: {'YES' if ok else 'NO'} — {msg}")
    return 0 if ok else 1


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


def _cmd_discover(args: argparse.Namespace) -> int:
    cams = _auto_find_cameras(timeout=args.timeout, iface=args.iface or None)
    if args.json:
        print(json.dumps([c.to_dict() for c in cams], indent=2))
        return 0 if cams else 1
    if not cams:
        print("No PPPP cameras discovered on active LAN/bridge interfaces.")
        return 1
    print(f"{'DEVICE ID':<20} {'IP:PORT':<22} {'IFACE':<12} {'PROTO':<8} {'RECOMMENDED APP'}")
    print("-" * 82)
    for c in cams:
        fam = c.family
        print(
            f"{c.uid_dashed:<20} {f'{c.ip}:{c.port}':<22} {c.iface or '-':<12} "
            f"{fam['protocol']:<8} {fam['primary_app']}"
        )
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


def _cmd_info(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        protocol=args.protocol,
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
    fam = cam.get("family") or {}
    print(f"Device ID (dashed)  : {cam['uid_dashed']}")
    print(f"Device ID (compact) : {cam['uid_compact']}")
    print(f"Camera Endpoint     : {cam['ip']}:{cam['port']} (iface={iface or 'default'})")
    print(f"Protocol            : {info['protocol']} ({fam.get('chipset_hint', '')})")
    print(f"Recommended App     : {fam.get('primary_app', 'YsxLite')}")
    print(f"Authenticated       : {info['logged_in']} ({args.user})")
    st = info.get("status") or {}
    if st.get("firmware"):
        print(f"Firmware            : {st['firmware']}")
    if st.get("mac") and st["mac"] != "00:00:00:00:00:00":
        print(f"MAC                 : {st['mac']}")
    if args.qr:
        print("\nScan in mobile app:")
        print(render_qr_terminal(cam["uid_dashed"]))
    return 0


def _cmd_qr(args: argparse.Namespace) -> int:
    text = args.text
    if not text:
        cams = _auto_find_cameras(timeout=2.5, iface=args.iface or None)
        if not cams:
            print("No camera discovered. Pass a string explicitly: pppp-cam-bridge qr PTZA-123456-ABCDE", file=sys.stderr)
            return 1
        text = cams[0].uid_dashed
    print(f"QR payload: {text}\n")
    print(render_qr_terminal(text))
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        resolution=args.resolution,
        protocol=args.protocol,
        auto_stream=True,
    )
    client.start()
    try:
        _, frame = client.wait_for_frame(0, timeout=args.timeout)
        if not frame:
            print(f"Timed out waiting for JPEG frame from {cam_ip}", file=sys.stderr)
            return 1
        out = Path(args.output)
        out.write_bytes(frame)
        print(f"Saved snapshot ({len(frame)} bytes) -> {out.resolve()}")
        return 0
    finally:
        client.stop()


def _cmd_record(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    store = MediaStore(base_dir=args.media_dir)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        resolution=args.resolution,
        protocol=args.protocol,
        auto_stream=True,
    )
    client.add_frame_listener(store.write_frame)
    client.start()
    try:
        _, first = client.wait_for_frame(0, timeout=10.0)
        if not first:
            print(f"Timed out waiting for stream from {cam_ip}", file=sys.stderr)
            return 1
        prefix = client.camera.uid_compact if client.camera else "camera"
        st = store.start_recording(prefix=prefix, fps=args.fps)
        print(f"Recording {args.seconds:.1f}s ({st['format']}) -> {store.recordings_dir / st['filename']} ...")
        time.sleep(max(1.0, args.seconds))
        res = store.stop_recording()
        saved = res.get("saved")
        if saved:
            print(f"Saved {saved['name']} ({saved['bytes']} bytes)")
            return 0
        print("Recording produced no output.", file=sys.stderr)
        return 1
    finally:
        client.remove_frame_listener(store.write_frame)
        client.stop()


def _cmd_pair(args: argparse.Namespace) -> int:
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        protocol=args.protocol,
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
                nets = client.scan_wifi(timeout=5.0)
                for n in nets:
                    if n["ssid"] == args.ssid and 1 <= n.get("channel", 0) <= 14:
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
    iface = args.iface or None
    cam_ip = (args.camera_ip or "").strip()
    target_ssid = args.ssid

    def _ensure_wifi_bridge() -> tuple[str, str | None] | None:
        if args.auto_wifi:
            bridge_if = iface or "wlan_cam"
            st = get_iface_state(bridge_if)
            if st.get("connected") and st.get("ip"):
                return (st.get("camera_ip") or "192.168.238.1", bridge_if)
            try:
                st = wifi_up(ssid=target_ssid, iface=bridge_if)
                return (st.get("camera_ip") or "192.168.238.1", bridge_if)
            except Exception as exc:
                logging.getLogger("pppp_cam_bridge.wifi").warning("Auto-WiFi reconnect pending: %s", exc)
                return None
        if not cam_ip or cam_ip.lower() == "auto":
            cams = _auto_find_cameras(timeout=1.5, iface=iface)
            if cams:
                return (cams[0].ip, cams[0].iface or iface)
        return None

    if args.auto_wifi:
        bridge_if = iface or "wlan_cam"
        iface = bridge_if
        st = get_iface_state(bridge_if)
        if st.get("connected") and st.get("ssid") and not target_ssid:
            target_ssid = st["ssid"]
        if not (st.get("connected") and st.get("ip")):
            try:
                st = wifi_up(ssid=target_ssid, iface=bridge_if)
                target_ssid = st.get("ssid") or target_ssid
            except Exception as exc:
                logging.getLogger("pppp_cam_bridge.wifi").warning("Initial auto-WiFi pending: %s", exc)
        if not cam_ip or cam_ip.lower() == "auto":
            cam_ip = st.get("camera_ip") or "192.168.238.1"
    else:
        cam_ip, iface = _resolve_target(args)

    listen_host = "0.0.0.0" if args.lan else args.host
    lan_exposed = args.lan or listen_host == "0.0.0.0"

    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=args.password,
        resolution=args.resolution,
        protocol=args.protocol,
        audio_codec=args.audio_codec,
        on_before_connect=_ensure_wifi_bridge,
    )
    client.start()
    srv = run_server(client, host=listen_host, port=args.port, media_dir=args.media_dir, lan_exposed=lan_exposed)
    local_url = f"http://127.0.0.1:{args.port}/"
    lan_url = f"http://{get_host_lan_ip()}:{args.port}/"
    print(f"PPPP Cam Bridge v{__version__} listening at {local_url} (camera={cam_ip}, iface={iface or 'auto'})", flush=True)
    if lan_exposed:
        print(f"LAN / Phone Safari URL: {lan_url}\n{render_qr_terminal(lan_url)}", flush=True)

    if args.open:
        try:
            subprocess.Popen(["xdg-open", local_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            webbrowser.open(local_url)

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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pppp-cam-bridge",
        description="Zero-downtime dual-Wi-Fi bridge, firewall-safe discovery, live MJPEG+audio viewer, recorder, and local provisioner for PPPP IP cameras.",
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

    p_disc = sub.add_parser("discover", help="Discover all PPPP cameras on active LAN & bridge interfaces")
    p_disc.add_argument("--iface", default="", help="Restrict discovery to a specific interface")
    p_disc.add_argument("--timeout", type=float, default=2.5, help="Discovery timeout per interface")
    p_disc.add_argument("--json", action="store_true", help="Output JSON")
    p_disc.set_defaults(func=_cmd_discover)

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

    p_info = sub.add_parser("info", help="Discover camera, log in, and print verified Device ID, firmware, and recommended app")
    p_info.add_argument("--camera-ip", default="auto", help="Camera IP or 'auto' (default: auto)")
    p_info.add_argument("--iface", default="", help="Interface to bind (default: auto-detect)")
    p_info.add_argument("-u", "--user", default="admin", help="Camera username (default: admin)")
    p_info.add_argument("-p", "--password", default="", help="Camera password (default: auto from camera family)")
    p_info.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_info.add_argument("--timeout", type=float, default=10.0, help="Discovery/login timeout seconds")
    p_info.add_argument("--qr", action="store_true", help="Also print scannable terminal QR code for Device ID")
    p_info.add_argument("--json", action="store_true", help="Output JSON")
    p_info.set_defaults(func=_cmd_info)

    p_qr = sub.add_parser("qr", help="Print a scannable terminal QR code for a camera UID or URL")
    p_qr.add_argument("text", nargs="?", default="", help="Payload string (auto-discovers camera UID if omitted)")
    p_qr.add_argument("--iface", default="", help="Interface for auto-discovery")
    p_qr.set_defaults(func=_cmd_qr)

    p_snap = sub.add_parser("snapshot", help="Capture a single JPEG snapshot from the camera")
    p_snap.add_argument("-o", "--output", default="snapshot.jpg", help="Output JPEG path (default: snapshot.jpg)")
    p_snap.add_argument("--camera-ip", default="auto")
    p_snap.add_argument("--iface", default="")
    p_snap.add_argument("-u", "--user", default="admin")
    p_snap.add_argument("-p", "--password", default="")
    p_snap.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_snap.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_snap.add_argument("--timeout", type=float, default=10.0)
    p_snap.set_defaults(func=_cmd_snapshot)

    p_rec = sub.add_parser("record", help="Record a timed video clip (MP4 via ffmpeg, or .mjpeg fallback)")
    p_rec.add_argument("--seconds", type=float, default=10.0, help="Recording duration in seconds (default: 10)")
    p_rec.add_argument("--fps", type=float, default=6.0, help="Target MP4 framerate (default: 6.0)")
    p_rec.add_argument("--media-dir", default="./media", help="Directory for saved recordings (default: ./media)")
    p_rec.add_argument("--camera-ip", default="auto")
    p_rec.add_argument("--iface", default="")
    p_rec.add_argument("-u", "--user", default="admin")
    p_rec.add_argument("-p", "--password", default="")
    p_rec.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_rec.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_rec.set_defaults(func=_cmd_record)

    p_pair = sub.add_parser("pair", help="Provision the camera onto your 2.4 GHz home Wi-Fi (no cloud app)")
    p_pair.add_argument("--ssid", required=True, help="Target 2.4 GHz home Wi-Fi SSID")
    p_pair.add_argument("--wifi-password", required=True, help="Target Wi-Fi password")
    p_pair.add_argument("--channel", type=int, default=0, help="Target Wi-Fi channel (auto-scanned if 0)")
    p_pair.add_argument("--camera-ip", default="auto", help="Camera IP or 'auto'")
    p_pair.add_argument("--iface", default="wlan_cam", help="Interface to bind")
    p_pair.add_argument("-u", "--user", default="admin")
    p_pair.add_argument("-p", "--password", default="")
    p_pair.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_pair.set_defaults(func=_cmd_pair)

    p_serve = sub.add_parser("serve", help="Start live MJPEG + audio browser console, recorder, and PTZ/Wi-Fi server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1)")
    p_serve.add_argument("--lan", action="store_true", help="Bind 0.0.0.0 and print a scannable phone browser QR code")
    p_serve.add_argument("--port", type=int, default=4000, help="Listen port (default: 4000)")
    p_serve.add_argument("--camera-ip", default="auto", help="Camera IP or 'auto' (default: auto)")
    p_serve.add_argument("--iface", default="", help="Interface to bind (default: auto-detect)")
    p_serve.add_argument("--auto-wifi", action="store_true", help="Automatically bridge virtual Wi-Fi interface to camera AP")
    p_serve.add_argument("--ssid", default=None, help="Camera AP SSID for --auto-wifi")
    p_serve.add_argument("-u", "--user", default="admin")
    p_serve.add_argument("-p", "--password", default="")
    p_serve.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_serve.add_argument("--audio-codec", default="alaw", choices=["alaw", "ulaw"])
    p_serve.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_serve.add_argument("--media-dir", default="./media", help="Directory for snapshots and recordings (default: ./media)")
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
