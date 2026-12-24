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
from typing import Any

from . import __version__
from .config import (
    ENV_API_TOKEN,
    ENV_CAM_PASSWORD,
    ENV_WIFI_PASSWORD,
    resolve_secret,
    validate_audio_codec,
    validate_bssid,
    validate_bridge_config,
    validate_camera_ip,
    validate_freq_mhz,
    validate_host,
    validate_iface_name,
    validate_port,
    validate_positive_float,
    validate_protocol,
    validate_resolution,
    validate_wifi_channel,
    validate_wifi_credentials,
)
from .diagnostics import (
    analyze_log_files,
    analyze_log_sources,
    analyze_log_stream,
    format_report_json,
    format_report_text,
)
from .errors import (
    BridgeError,
    ConfigValidationError,
    DiagnosticError,
    configure_logging,
    structured_error_from_exception,
)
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

log = logging.getLogger("pppp_cam_bridge.cli")


def _auto_find_cameras(timeout: float = 2.0, iface: str | None = None) -> list[DiscoveredCamera]:
    """Probe active LAN and bridge interfaces to find all reachable PPPP cameras."""
    found: dict[str, DiscoveredCamera] = {}
    targets = get_lan_broadcast_targets()
    if iface:
        safe_iface = validate_iface_name(iface)
        targets = [t for t in targets if t["iface"] == safe_iface] or [
            {"iface": safe_iface, "broadcast": "255.255.255.255", "gateway_guess": "192.168.238.1"}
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
    iface: str | None = validate_iface_name(args.iface, allow_empty=True) or None
    cam_ip: str = validate_camera_ip(args.camera_ip, allow_auto=True)

    if cam_ip != "auto":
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
    timeout = validate_positive_float(args.timeout, "timeout", min_value=0.1, max_value=120.0)
    iface = validate_iface_name(args.iface, allow_empty=True) or None
    cams = _auto_find_cameras(timeout=timeout, iface=iface)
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
    iface = validate_iface_name(args.iface)
    bssid = validate_bssid(args.bssid)
    freq = validate_freq_mhz(args.freq)
    state = wifi_up(ssid=args.ssid, iface=iface, bssid=bssid, freq_mhz=freq)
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
    iface = validate_iface_name(args.iface)
    res = wifi_down(iface=iface)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Cleaned up {res['iface']} (iface_removed={res['removed_iface']}, nm_conf_removed={res['removed_nm_conf']})")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    timeout = validate_positive_float(args.timeout, "timeout", min_value=0.2, max_value=300.0)
    protocol = validate_protocol(args.protocol)
    password, _ = resolve_secret(args.password, ENV_CAM_PASSWORD)
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=password,
        protocol=protocol,
        auto_stream=False,
    )
    client.start()
    try:
        deadline = time.monotonic() + timeout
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
        iface = validate_iface_name(args.iface, allow_empty=True) or None
        cams = _auto_find_cameras(timeout=2.5, iface=iface)
        if not cams:
            print("No camera discovered. Pass a string explicitly: pppp-cam-bridge qr PTZA-123456-ABCDE", file=sys.stderr)
            return 1
        text = cams[0].uid_dashed
    print(f"QR payload: {text}\n")
    print(render_qr_terminal(text))
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    timeout = validate_positive_float(args.timeout, "timeout", min_value=0.2, max_value=300.0)
    protocol = validate_protocol(args.protocol)
    resolution = validate_resolution(args.resolution)
    password, _ = resolve_secret(args.password, ENV_CAM_PASSWORD)
    cam_ip, iface = _resolve_target(args)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=password,
        resolution=resolution,
        protocol=protocol,
        auto_stream=True,
    )
    client.start()
    try:
        _, frame = client.wait_for_frame(0, timeout=timeout)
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
    seconds = validate_positive_float(args.seconds, "seconds", min_value=0.5, max_value=86400.0)
    fps = validate_positive_float(args.fps, "fps", min_value=1.0, max_value=60.0)
    protocol = validate_protocol(args.protocol)
    resolution = validate_resolution(args.resolution)
    password, _ = resolve_secret(args.password, ENV_CAM_PASSWORD)
    cam_ip, iface = _resolve_target(args)

    store = MediaStore(base_dir=args.media_dir)
    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=password,
        resolution=resolution,
        protocol=protocol,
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
        st = store.start_recording(prefix=prefix, fps=fps)
        print(f"Recording {seconds:.1f}s ({st['format']}) -> {store.recordings_dir / st['filename']} ...")
        try:
            time.sleep(seconds)
        except KeyboardInterrupt:
            print("\nRecording interrupted; finalizing file...")
        res = store.stop_recording()
        saved = res.get("saved")
        if saved:
            print(f"Saved {saved['name']} ({saved['bytes']} bytes)")
            return 0
        print("Recording produced no output.", file=sys.stderr)
        return 1
    finally:
        if store.is_recording():
            store.stop_recording()
        client.remove_frame_listener(store.write_frame)
        client.stop()


def _cmd_pair(args: argparse.Namespace) -> int:
    protocol = validate_protocol(args.protocol)
    channel = validate_wifi_channel(args.channel)
    cam_password, _ = resolve_secret(args.password, ENV_CAM_PASSWORD)
    wifi_password, _ = resolve_secret(
        args.wifi_password,
        ENV_WIFI_PASSWORD,
        required=True,
        label="wifi_password",
    )
    ssid, wifi_password = validate_wifi_credentials(args.ssid, wifi_password)
    cam_ip, iface = _resolve_target(args)

    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=cam_password,
        protocol=protocol,
        auto_stream=False,
    )
    client.start()
    try:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not client.logged_in:
            time.sleep(0.15)
        if not client.logged_in:
            print(
                f"Failed to log in to camera before provisioning ({client.last_error or 'timeout'}).",
                file=sys.stderr,
            )
            return 1
        if channel == 0:
            try:
                nets = client.scan_wifi(timeout=5.0)
                for n in nets:
                    if n["ssid"] == ssid and 1 <= n.get("channel", 0) <= 14:
                        channel = n["channel"]
                        break
            except Exception as exc:
                log.warning("Pre-provisioning camera Wi-Fi scan skipped (%s); using channel=0", exc)
        acked = client.provision_wifi(ssid=ssid, password=wifi_password, channel=channel)
        print(f"Provisioned SSID={ssid!r} (channel={channel}, acked={acked}). Camera should join your router.")
        return 0
    finally:
        client.stop()


def _cmd_serve(args: argparse.Namespace) -> int:
    host = validate_host(args.host)
    port = validate_port(args.port)
    protocol = validate_protocol(args.protocol)
    resolution = validate_resolution(args.resolution)
    audio_codec = validate_audio_codec(args.audio_codec)
    password, _ = resolve_secret(args.password, ENV_CAM_PASSWORD)
    iface: str | None = validate_iface_name(args.iface, allow_empty=True) or None
    cam_ip = validate_camera_ip(args.camera_ip, allow_auto=True)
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
        if cam_ip == "auto":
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
        if cam_ip == "auto":
            cam_ip = st.get("camera_ip") or "192.168.238.1"
    else:
        cam_ip, iface = _resolve_target(args)

    listen_host = "0.0.0.0" if args.lan else host
    lan_exposed = args.lan or listen_host == "0.0.0.0"
    api_token, token_src = resolve_secret(args.api_token, ENV_API_TOKEN)
    max_snaps = args.max_snapshots
    max_recs = args.max_recordings
    if max_snaps is not None and max_snaps <= 0:
        raise ConfigValidationError("--max-snapshots must be a positive integer.", code="CFG_OUT_OF_RANGE")
    if max_recs is not None and max_recs <= 0:
        raise ConfigValidationError("--max-recordings must be a positive integer.", code="CFG_OUT_OF_RANGE")

    client = PpppCameraClient(
        camera_ip=cam_ip,
        iface=iface,
        username=args.user,
        password=password,
        resolution=resolution,
        protocol=protocol,
        audio_codec=audio_codec,
        on_before_connect=_ensure_wifi_bridge,
    )
    client.start()
    srv = run_server(
        client,
        host=listen_host,
        port=port,
        media_dir=args.media_dir,
        lan_exposed=lan_exposed,
        api_token=api_token or None,
        max_snapshots=max_snaps,
        max_recordings=max_recs,
    )
    local_url = f"http://127.0.0.1:{port}/"
    lan_url = f"http://{get_host_lan_ip()}:{port}/"
    auth_note = f", api_auth={token_src}" if api_token else ""
    print(
        f"PPPP Cam Bridge v{__version__} listening at {local_url} "
        f"(camera={cam_ip}, iface={iface or 'auto'}{auth_note})",
        flush=True,
    )
    if lan_exposed:
        try:
            qr_art = render_qr_terminal(lan_url)
            print(f"LAN / Phone Safari URL: {lan_url}\n{qr_art}", flush=True)
        except ValueError:
            print(f"LAN / Phone Safari URL: {lan_url} (URL too long for terminal QR)", flush=True)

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
        # Stop camera client first so active /stream.mjpg and /audio.wav handlers wake up and exit
        client.stop()
        srv.server_close()
    return 0


def _cmd_diagnose(args: argparse.Namespace) -> int:
    """Strictly offline analysis of existing application logs and optional configuration checks."""
    log_files: list[str] = list(args.diag_log_files or [])
    output_fmt = "json" if args.json else args.format

    config_validation: dict[str, Any] | None = None
    if args.validate_config or args.config_file:
        cfg_params: dict[str, Any] = {}
        if args.config_file:
            cfg_path = Path(args.config_file)
            if not cfg_path.is_file():
                raise DiagnosticError(
                    f"Configuration file does not exist: {cfg_path}",
                    code="DIAG_CONFIG_NOT_FOUND",
                    details={"path": str(cfg_path)},
                )
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise DiagnosticError(
                    f"Cannot parse JSON configuration file {cfg_path}: {exc}",
                    code="DIAG_CONFIG_INVALID_JSON",
                    details={"path": str(cfg_path)},
                ) from exc
            if not isinstance(loaded, dict):
                raise DiagnosticError(
                    f"Configuration file {cfg_path} must contain a JSON object.",
                    code="DIAG_CONFIG_INVALID_JSON",
                )
            cfg_params.update(loaded)
        for field in ("host", "port", "camera_ip", "iface", "protocol", "resolution", "audio_codec", "timeout", "fps", "channel"):
            val = getattr(args, field, None)
            if val is not None:
                cfg_params[field] = val
        config_validation = validate_bridge_config(cfg_params)

    if not log_files and config_validation is None:
        raise DiagnosticError(
            "Provide at least one --log-file <path> (or '-' for stdin) or --validate-config.",
            code="DIAG_NO_INPUT",
            remediation="Example: `pppp-cam-bridge diagnose --log-file /var/log/pppp-cam-bridge.log --format text`.",
        )

    if not log_files:
        report = analyze_log_sources(
            [],
            redact_uids=args.redact_uids,
            config_validation=config_validation,
        )
    elif len(log_files) == 1 and log_files[0] == "-":
        report = analyze_log_stream(
            sys.stdin,
            source="<stdin>",
            redact_uids=args.redact_uids,
            config_validation=config_validation,
        )
    else:
        if "-" in log_files:
            # Mix stdin with file paths cleanly
            named_sources: list[tuple[str, Any]] = []
            for item in log_files:
                if item == "-":
                    named_sources.append(("<stdin>", sys.stdin.read().splitlines()))
                else:
                    p = Path(item)
                    if not p.is_file():
                        raise DiagnosticError(
                            f"Log file does not exist or is not a file: {p}",
                            code="DIAG_LOG_NOT_FOUND",
                            details={"path": str(p)},
                        )
                    named_sources.append((str(p), p.read_text(encoding="utf-8", errors="replace").splitlines()))
            report = analyze_log_sources(
                named_sources,
                redact_uids=args.redact_uids,
                config_validation=config_validation,
            )
        else:
            report = analyze_log_files(
                log_files,
                redact_uids=args.redact_uids,
                config_validation=config_validation,
            )

    rendered = format_report_json(report) if output_fmt == "json" else format_report_text(report)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if config_validation is not None and not config_validation.get("valid", True):
        return 1
    if args.fail_on == "error" and report.health_status == "unhealthy":
        return 1
    if args.fail_on == "warning" and report.health_status in ("unhealthy", "degraded"):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pppp-cam-bridge",
        description="Zero-downtime dual-Wi-Fi bridge, firewall-safe discovery, live MJPEG+audio viewer, recorder, offline diagnostics, and local provisioner for PPPP IP cameras.",
    )
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    p.add_argument(
        "--log-format",
        default="text",
        choices=["text", "json"],
        help="Logging output format (default: text; use 'json' for JSONL structured logs)",
    )
    p.add_argument(
        "--log-file",
        dest="app_log_file",
        default=None,
        help="Optional file path to mirror redacted application logs",
    )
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
    p_info.add_argument(
        "-p",
        "--password",
        default="",
        help=f"Camera password (prefer {ENV_CAM_PASSWORD} env var; default: auto from camera family)",
    )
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
    p_snap.add_argument("-p", "--password", default="", help=f"Camera password (prefer {ENV_CAM_PASSWORD} env var)")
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
    p_rec.add_argument("-p", "--password", default="", help=f"Camera password (prefer {ENV_CAM_PASSWORD} env var)")
    p_rec.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_rec.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_rec.set_defaults(func=_cmd_record)

    p_pair = sub.add_parser("pair", help="Provision the camera onto your 2.4 GHz home Wi-Fi (no cloud app)")
    p_pair.add_argument("--ssid", required=True, help="Target 2.4 GHz home Wi-Fi SSID")
    p_pair.add_argument(
        "--wifi-password",
        default="",
        help=f"Target Wi-Fi password (prefer {ENV_WIFI_PASSWORD} env var)",
    )
    p_pair.add_argument("--channel", type=int, default=0, help="Target Wi-Fi channel (auto-scanned if 0)")
    p_pair.add_argument("--camera-ip", default="auto", help="Camera IP or 'auto'")
    p_pair.add_argument("--iface", default="wlan_cam", help="Interface to bind")
    p_pair.add_argument("-u", "--user", default="admin")
    p_pair.add_argument("-p", "--password", default="", help=f"Camera password (prefer {ENV_CAM_PASSWORD} env var)")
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
    p_serve.add_argument("-p", "--password", default="", help=f"Camera password (prefer {ENV_CAM_PASSWORD} env var)")
    p_serve.add_argument("--protocol", default="auto", choices=["auto", "binary", "json"])
    p_serve.add_argument("--audio-codec", default="alaw", choices=["alaw", "ulaw"])
    p_serve.add_argument("--resolution", default="hd", choices=["qvga", "vga", "hd", "fd", "ud"])
    p_serve.add_argument("--media-dir", default="./media", help="Directory for snapshots and recordings (default: ./media)")
    p_serve.add_argument("--max-snapshots", type=int, default=None, help="Optional retention limit for saved snapshots")
    p_serve.add_argument("--max-recordings", type=int, default=None, help="Optional retention limit for saved recordings")
    p_serve.add_argument(
        "--api-token",
        default="",
        help=f"Optional API bearer token for web/API access (prefer {ENV_API_TOKEN} env var; recommended with --lan)",
    )
    p_serve.add_argument("--open", action="store_true", help="Open dashboard in default browser")
    p_serve.set_defaults(func=_cmd_serve)

    p_diag = sub.add_parser(
        "diagnose",
        help="Offline analysis of existing application logs and configuration validation (zero network access)",
    )
    p_diag.add_argument(
        "--log-file",
        dest="diag_log_files",
        action="append",
        default=[],
        help="Path to an existing application log file (repeatable; pass '-' to read from stdin)",
    )
    p_diag.add_argument(
        "--format",
        default="text",
        choices=["text", "json"],
        help="Diagnostic report output format (default: text)",
    )
    p_diag.add_argument("--json", action="store_true", help="Shortcut for --format json")
    p_diag.add_argument("-o", "--output", default="", help="Write diagnostic report to file instead of stdout")
    p_diag.add_argument("--redact-uids", action="store_true", help="Mask middle/suffix digits of camera UIDs for issue sharing")
    p_diag.add_argument(
        "--fail-on",
        default="never",
        choices=["never", "error", "warning"],
        help="Exit non-zero if report health reaches the specified severity threshold (default: never)",
    )
    p_diag.add_argument("--validate-config", action="store_true", help="Validate supplied bridge config parameters offline")
    p_diag.add_argument("--config-file", default="", help="Optional JSON config file to validate offline")
    p_diag.add_argument("--host", default=None, help="Config validation: listen host")
    p_diag.add_argument("--port", default=None, help="Config validation: listen port")
    p_diag.add_argument("--camera-ip", default=None, help="Config validation: camera IP or 'auto'")
    p_diag.add_argument("--iface", default=None, help="Config validation: interface name")
    p_diag.add_argument("--protocol", default=None, help="Config validation: protocol mode")
    p_diag.add_argument("--resolution", default=None, help="Config validation: video resolution")
    p_diag.add_argument("--audio-codec", default=None, help="Config validation: audio codec")
    p_diag.add_argument("--timeout", default=None, help="Config validation: timeout seconds")
    p_diag.add_argument("--fps", default=None, help="Config validation: recording FPS")
    p_diag.add_argument("--channel", default=None, help="Config validation: 2.4 GHz Wi-Fi channel")
    p_diag.set_defaults(func=_cmd_diagnose)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    want_json = bool(getattr(args, "json", False) or getattr(args, "format", None) == "json")
    try:
        configure_logging(verbose=args.verbose, log_format=args.log_format, log_file=args.app_log_file)
        return args.func(args)
    except ConfigValidationError as exc:
        err = exc.to_dict()
        if want_json:
            print(json.dumps({"ok": False, "error": err["message"], "error_detail": err}, indent=2), file=sys.stderr)
        else:
            print(f"Configuration error [{err['code']}]: {err['message']}", file=sys.stderr)
            print(f"Hint: {err['remediation']}", file=sys.stderr)
        return 2
    except BridgeError as exc:
        err = exc.to_dict()
        if want_json:
            print(json.dumps({"ok": False, "error": err["message"], "error_detail": err}, indent=2), file=sys.stderr)
        else:
            print(f"Error [{err['code']}]: {err['message']}", file=sys.stderr)
            print(f"Hint: {err['remediation']}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.verbose:
            raise
        err = structured_error_from_exception(exc)
        if want_json:
            print(json.dumps({"ok": False, "error": err["message"], "error_detail": err}, indent=2), file=sys.stderr)
        else:
            print(f"Error [{err['code']}]: {err['message']}", file=sys.stderr)
            print(f"Hint: {err['remediation']}", file=sys.stderr)
        return 1
