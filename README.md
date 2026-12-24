# PPPP Cam Bridge

**Connect, recover lost Device IDs + QR codes, stream live MJPEG video & G.711 audio, record MP4 clips, control PTZ, and provision Wi-Fi on budget PPPP IP cameras (`PTZA`, `PTZD`, `FTYC`, `BATE`, `DGOK`, `DGOA`, A9/X5) locally from Linux — without dropping your internet connection and without touching any proprietary cloud app.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Zero dependencies](https://img.shields.io/badge/dependencies-stdlib_only-brightgreen.svg)](pyproject.toml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/pppp-cam-bridge)](https://github.com/zwanski2019/pppp-cam-bridge/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/pppp-cam-bridge?style=social)](https://github.com/zwanski2019/pppp-cam-bridge/stargazers)

[Features](#feature-highlights) • [Install](#install) • [Usage](#quick-start) • [Diagnostics](#offline-diagnostics--structured-logging) • [How it works](#how-it-works) • [Known Limitations](#known-limitations) • [Contributing](#contributing)

**Zero external Python dependencies** (Python 3.9–3.14+ standard library only; optional `ffmpeg` enables direct H.264 MP4 recording with automatic `.mjpeg` fallback).

![pppp-cam-bridge --help](assets/demo.svg)

---

## Why This Exists

Budget Wi-Fi PTZ and mini IP cameras (sold under dozens of white-label brands using apps like *YsxLite*, *FtyCamPro*, *HDWiFiCamPro*, or *iWFCam*) have four recurring pain points:

1. **Lost carton / unknown Device ID & app:** You don't know the `XXXX-######-XXXXX` P2P UID, the QR code, or which mobile app matches your firmware prefix.
2. **Connecting to the camera's hotspot kills your internet:** Joining the camera's open AP normally disconnects your laptop from your router.
3. **Stateful firewalls silently break discovery:** PPPP cameras listen for `LAN_SEARCH` on UDP `32108` but reply from a **random high UDP source port** (e.g. `51979`). Standard tools silently time out under `ufw`, `firewalld`, or `nftables`.
4. **Forced cloud apps:** Viewing live video, listening to audio, recording, or configuring home Wi-Fi normally requires registering with an unverified mobile app.

---

## Feature Highlights

- **Zero-downtime dual-Wi-Fi bridge (`wifi-up` / `wifi-down`):** On adapters supporting dual-STA concurrency (e.g. Intel `iwlwifi` AX200/AX210/BE200), creates an unmanaged virtual interface (`wlan_cam`), connects to the camera's 2.4 GHz AP while keeping your primary 5 GHz internet intact, and acquires DHCP via raw sockets without touching routes or DNS.
- **Zero-config LAN & multi-camera discovery (`discover`):** Automatically finds all PPPP cameras across active LAN and bridge interfaces (`--camera-ip auto` is the default).
- **Firewall-safe discovery:** Catches the camera's random-port `PUNCH_PKT` reply via a brief `AF_PACKET` listener whenever `CAP_NET_RAW` is available (works for both `sudo` and non-root `systemd` `AmbientCapabilities=CAP_NET_RAW`), then completes the handshake over a regular UDP socket without modifying `ufw`/`nftables` rules.
- **Binary + JSON + XOR1 auto-detection & verified authentication:** Supports both Binary PPPP (`PTZA`, `PTZD`, `FTYC`, `BATE`, `TBAT`, `ACCQ`) and JSON PPPP (`DGOK`, `DGOA`, `DGOB`, `DGB`, `DBG`) cameras over both plain UDP and **XOR1-encrypted UDP transport**, validates login acknowledgements before streaming (with symbolic Binary ACK error decoding), and automatically redacts credentials/tokens from logs and `/api/info`.
- **Offline Log Diagnostics & Structured Error Reporting (`diagnose`):** Analyze existing text, JSONL, `journalctl`, or Docker logs strictly offline (zero network access, zero fabricated metrics) with per-minute error timelines, JSON and human-readable troubleshooting reports, offline CLI/`--config-file` validation, downloadable redacted support bundles (`/api/diagnostics/bundle.json`), and a read-only `/api/diagnostics` runtime endpoint.
- **Observability, NVR & Security Ready:** Built-in **Server-Sent Events** (`/api/events`), **Prometheus metrics** (`/metrics`), Docker/systemd **healthchecks** (`/healthz`), auto-generated **`/go2rtc.yml`** & **`/frigate.yml`** configs, strict zero-`unsafe-inline` **Content-Security-Policy**, **CSRF** (`Sec-Fetch-Site`/`Origin`) protection, per-IP rate limiting, and optional **Bearer / HttpOnly cookie API auth** (`--api-token` / `PPPP_API_TOKEN`).
- **Broadcast-Style Local Optical Console (`serve`):**
  - Live **MJPEG video** (`/stream.mjpg`) with optical tally HUD, live observed FPS/motion Canvas sparkline, throughput/packet/drop telemetry, resolution & orientation controls, fullscreen, one-click **Reconnect**, and **Brightness / Contrast / Saturation / Sharpness** image sliders
  - On-demand **Live 8 kHz G.711 Audio** (`/audio.wav` — pure-Python A-law & μ-law decoder, works on Python 3.13/3.14 without `audioop`, supports both DRW Channel 2 and FTYC muxed Channel 1 audio)
  - **Local MP4 Recording & Snapshot Gallery** (H.264 MP4 via `ffmpeg` or raw `.mjpeg` fallback, HTTP `Range` seekable streaming, disk usage telemetry, optional `--max-recordings` / `--max-snapshots` retention)
  - **PTZ Control, Presets & Patrol** (hold-to-move D-pad, Binary PTZ presets `P1–P4`, horizontal/vertical patrol sweeps, Center, WASD + Arrow keys + Space + `?` keyboard shortcut guide)
  - **Motion Activity Telemetry** (lightweight zero-dependency frame-delta activity score + event log)
  - **Lost-Box QR Code Generator** (pure-Python ISO/IEC 18004 SVG & terminal QR codes for mobile app pairing AND `--lan` phone Safari viewing!)
  - **Local 2.4 GHz Home Wi-Fi Provisioning** (move the camera onto your router directly over PPPP with zero cloud app; supports `PPPP_CAM_PASSWORD` and `PPPP_WIFI_PASSWORD` env vars)
  - **Home Assistant / go2rtc / Frigate / Prometheus Integration Tab** + **Live & Offline Diagnostics Tab (`Diag`)**

---

## Supported Camera Families

| UID Prefix | Protocol | Default Login | Companion Mobile App |
| --- | --- | --- | --- |
| `PTZA`, `PTZD`, `PTZ`, `PIZ` | Binary PPPP | `admin` / `admin` | **YsxLite** *(alt: FtyCamPro)* |
| `FTYC`, `FTZ` | Binary PPPP | `admin` / `admin` | **FtyCamPro** *(alt: YsxLite)* |
| `BATE`, `BATC`, `TBAT` | Binary PPPP | `admin` / `admin` | **YsxLite** / **FtyCamPro** |
| `DGOK`, `DGOA`, `DGB`, `DBG` | JSON PPPP | `admin` / `6666` | **HDWiFiCamPro** *(alt: LookCam)* |

---

## Install

```bash
pipx install git+https://github.com/zwanski2019/pppp-cam-bridge
# or
uv tool install git+https://github.com/zwanski2019/pppp-cam-bridge
pppp-cam-bridge --help
```

Discovery, bridging and streaming need raw sockets, so run those commands with `sudo` (or grant `CAP_NET_RAW`, as the [systemd unit](systemd/pppp-cam-bridge.service) does). When installed with pipx under your user, call it as `sudo "$(command -v pppp-cam-bridge)" serve --open`.

From source, no install needed: clone the repo and run `python3 -m pppp_cam_bridge`, as in the Quick Start below.

---

## Quick Start

```bash
git clone https://github.com/zwanski2019/pppp-cam-bridge.git
cd pppp-cam-bridge

# 1. Check if your Wi-Fi adapter supports simultaneous dual-STA mode
python3 -m pppp_cam_bridge check

# 2. If camera is already on your home router: auto-discover & open browser console
sudo python3 -m pppp_cam_bridge serve --open

# 3. If camera is fresh in open AP mode: bridge without losing internet & open console
sudo python3 -m pppp_cam_bridge serve --auto-wifi --open

# 4. View on your iPhone/Android Safari too (binds 0.0.0.0 + prints scannable QR code)
sudo python3 -m pppp_cam_bridge serve --lan
```

### CLI Commands

```bash
# Discover all PPPP cameras on active LAN & bridge interfaces
sudo python3 -m pppp_cam_bridge discover

# Scan nearby open Wi-Fi hotspots for unconfigured cameras
python3 -m pppp_cam_bridge scan

# Recover lost Device ID, firmware, recommended app, and print a scannable QR code
sudo python3 -m pppp_cam_bridge info --qr

# Print a scannable terminal QR code for any UID or URL
python3 -m pppp_cam_bridge qr PTZA-123456-ABCDE

# Capture a single JPEG snapshot from the CLI
sudo python3 -m pppp_cam_bridge snapshot -o porch.jpg

# Record a 15-second MP4/MJPEG clip from the CLI
sudo python3 -m pppp_cam_bridge record --seconds 15

# Provision the camera onto your 2.4 GHz home Wi-Fi (no mobile app needed)
# Prefer environment variables over CLI flags so passwords stay out of `ps` and shell history:
export PPPP_CAM_PASSWORD="YOUR_CAMERA_PASSWORD"
export PPPP_WIFI_PASSWORD="YOUR_ROUTER_PASSWORD"
sudo -E python3 -m pppp_cam_bridge wifi-up
sudo -E python3 -m pppp_cam_bridge pair --ssid "YOUR_2_4GHZ_WIFI"
sudo python3 -m pppp_cam_bridge wifi-down
```

---

## Offline Diagnostics & Structured Logging

`pppp-cam-bridge` includes a strictly offline diagnostics analyzer (`diagnose`) that opens zero network sockets, performs no device discovery or scanning, automatically redacts credentials/tokens, and derives every metric strictly from observed log lines and configuration inputs.

```bash
# Emit redacted structured JSONL logs during operation
sudo python3 -m pppp_cam_bridge --log-format json --log-file /var/log/pppp-cam-bridge.jsonl serve

# Analyze existing text, JSONL, journalctl, or Docker logs offline (human-readable report)
python3 -m pppp_cam_bridge diagnose --log-file /var/log/pppp-cam-bridge.jsonl

# Export a machine-readable JSON diagnostic report with camera UIDs masked for issue sharing
python3 -m pppp_cam_bridge diagnose --log-file bridge.log --format json --redact-uids -o report.json

# Pipe journald output directly to offline diagnostics
journalctl -u pppp-cam-bridge -n 500 | python3 -m pppp_cam_bridge diagnose --log-file -

# Validate bridge settings offline before deploying
python3 -m pppp_cam_bridge diagnose --validate-config --host 127.0.0.1 --port 4000 --camera-ip 192.168.1.50 --iface wlan0
```

---

## Docker & systemd Deployment

### Docker Compose (Always-On Home Server / Raspberry Pi)

```bash
docker compose up -d
```

Uses `network_mode: host` so UDP `32108` LAN discovery reaches cameras directly, and persists snapshots/recordings in `./media`.

### systemd Service

See [systemd/pppp-cam-bridge.service](systemd/pppp-cam-bridge.service) for a ready-to-use Linux service unit using `AmbientCapabilities=CAP_NET_RAW`.

---

## HTTP API Reference

When running `serve` (default `http://127.0.0.1:4000`):

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Local optical browser console (strict CSP, `/static/app.css` & `/static/app.js`) |
| `/healthz` | `GET` | Container/service healthcheck JSON (`?strict=1` returns `503` unless live streaming) |
| `/metrics` | `GET` | Prometheus / OpenMetrics text telemetry (FPS, bitrate, frames, drops, packets, storage) |
| `/go2rtc.yml` | `GET` | Auto-generated `go2rtc` stream configuration YAML |
| `/frigate.yml` | `GET` | Auto-generated Frigate NVR configuration YAML |
| `/stream.mjpg` | `GET` | Live `multipart/x-mixed-replace` MJPEG video stream (VLC / ffplay / Home Assistant) |
| `/audio.wav` | `GET` | On-demand live 8 kHz 16-bit PCM WAV stream (decoded from G.711 A-law/μ-law) |
| `/snapshot.jpg` | `GET` | Latest JPEG frame (`?download=1` downloads, `?save=1` stores in gallery) |
| `/api/info` | `GET` | JSON version, device identity, transport encryption, redacted status, observed telemetry, storage & recording state |
| `/api/events` | `GET` | Server-Sent Events (`text/event-stream`) pushing real-time `info` + `diagnostics` snapshots |
| `/api/diagnostics` | `GET` | Read-only structured runtime diagnostic summary, recent redacted errors, and troubleshooting recommendations |
| `/api/diagnostics/bundle.json` | `GET` | Downloadable sanitized diagnostic support bundle (`?redact_uids=1` by default) |
| `/api/diagnostics/analyze` | `POST` | Strictly offline log analyzer (`{"log_text": "...", "redact_uids": false}`) returning structured JSON + text report |
| `/api/auth/session` | `POST` | Exchange `{"token": "..."}` for an `HttpOnly; SameSite=Lax` session cookie when `--api-token` / `PPPP_API_TOKEN` is enabled |
| `/api/reconnect` | `POST` | Trigger immediate clean PPPP session reconnect without restarting the server |
| `/api/qr.svg` | `GET` | Scannable SVG QR code (`?target=uid`, `?target=url`, or `?data=...`) |
| `/api/snapshots` | `GET` / `POST` | List saved snapshots or capture a new snapshot into gallery |
| `/api/snapshots/<name>` | `DELETE` | Delete a saved snapshot |
| `/api/recordings` | `GET` | List saved MP4/MJPEG recordings, disk storage stats & active recorder state |
| `/recordings/<name>` | `GET` | Stream saved recording in chunks with HTTP `Range` (`206 Partial Content`) support (`?download=1` downloads) |
| `/api/record/start` | `POST` | Start local recording |
| `/api/record/stop` | `POST` | Stop & finalize recording |
| `/api/recordings/<name>` | `DELETE` | Delete a saved recording |
| `/api/wifi/scan` | `GET` | Scan nearby 2.4 GHz networks from the camera |
| `/api/wifi/pair` | `POST` | Provision home Wi-Fi (`{"ssid": "...", "password": "...", "channel": 0}`) |
| `/api/ptz` | `POST` | `{"direction": "up|down|left|right|left_right|up_down|center|stop", "mode": "start|stop|step"}` |
| `/api/ptz/preset` | `POST` | Save, recall, or delete Binary PPPP PTZ presets (`{"action": "save|goto|delete", "slot": 1..8}`) |
| `/api/video` | `POST` | Tune `resolution`, `rotate`, `brightness`, `contrast`, `saturation`, `sharpness`, `framerate`, `bitrate` |
| `/api/audio/codec` | `POST` | Switch live audio decoder (`{"codec": "alaw" | "ulaw"}`) |
| `/api/motion` | `POST` | Adjust motion alert threshold (`{"threshold": 18}`) |
| `/api/light` / `/api/ir` | `POST` | Toggle white fill LED / IR cut filter |
| `/api/sync-clock` | `POST` | Sync camera RTC and timezone to host clock |
| `/api/reboot` | `POST` | Reboot camera |

---

## How it works

1. **Bridge** (`wifi-up`): adds a virtual station interface on the same Wi-Fi card, tells NetworkManager to leave it alone through a runtime-only config in `/run`, joins the camera's open AP and takes a DHCP lease over raw sockets, so your main connection, routes and DNS stay as they were.
2. **Discover**: broadcasts the PPPP `LAN_SEARCH` on UDP 32108. Cameras answer from a random high port that a stateful firewall would drop, so a short `AF_PACKET` listener catches the `PUNCH_PKT`, then the handshake continues over a normal UDP socket, which creates an ordinary conntrack entry.
3. **Session**: picks Binary or JSON PPPP from the Device ID prefix in the reply (or `--protocol`), logs in with the family's default credentials (or yours), and speaks the reliable DRW channel for commands, video and audio.
4. **Serve**: a stdlib HTTP server re-publishes frames as MJPEG, decodes G.711 audio to WAV, records through `ffmpeg` when present, and exposes PTZ, image, Wi-Fi and clock controls as a small JSON API.

---

## Protocol Credits & Prior Art

The PPPP Binary & JSON command tables, `xq` byte-rotation cipher, G.711 codec specs, PTZ passthrough framing, and 264-byte Wi-Fi provisioning structures build on the community reverse-engineering work in:

- [devbis/aiopppp](https://github.com/devbis/aiopppp) & [DevLn/aiopppp](https://github.com/DevLn/aiopppp)
- [DavidVentura/cam-reverse](https://github.com/DavidVentura/cam-reverse)

---

## Security & Safety Notes

- The web server binds to `127.0.0.1` by default so your camera feed and controls are **not** exposed to the LAN unless you pass `--lan` or `--host 0.0.0.0`.
- Prefer `PPPP_CAM_PASSWORD` and `PPPP_WIFI_PASSWORD` environment variables over CLI password flags so credentials do not appear in process lists or shell history.
- Built-in logging, `/api/info`, structured API errors, and offline diagnostic reports automatically redact passwords, Wi-Fi keys, and session tickets.
- Remember to change your camera's default password (`admin`/`admin` or `admin`/`6666`) after onboarding.
- Only connect to cameras you own or have explicit authorization to manage.
- Runtime NetworkManager isolation is written to `/run/NetworkManager/conf.d/` (ephemeral tmpfs — never touches `/etc`) and cleaned up by `wifi-down`.

## Known Limitations

- **Linux-only dual-STA Wi-Fi bridge:** `wifi-up` / `wifi-down` require Linux, `iw`, `ip`, `nmcli`, elevated privileges (`CAP_NET_ADMIN` / `sudo`), and a wireless driver advertising `managed <= 2` with `#channels <= 2`. Other platforms can still run `serve`, `info`, `diagnose`, and LAN workflows where supported.
- **Firewall-safe raw socket sniffer:** Bypassing stateful firewall drops on random high UDP source ports requires `CAP_NET_RAW` (or `sudo`). Without `CAP_NET_RAW`, discovery falls back to standard UDP sockets and may time out under strict `ufw`/`nftables` rules.
- **QR code capacity:** The zero-dependency ISO/IEC 18004 encoder implements Versions 1–4 (ECC Level M, max 62 UTF-8 bytes). Longer URLs or strings are rejected cleanly with a structured error.
- **Protocol feature parity:** Clock sync (`sync_clock` / `/api/sync-clock`) is implemented for Binary PPPP cameras only; JSON PPPP cameras honestly report `supported: false, synced: false`. On-demand audio start/stop commands target Binary PPPP cameras; JSON audio behavior depends on camera firmware.
- **Recording format:** H.264 MP4 recording requires an external `ffmpeg` binary built with `libx264` and records video-only MJPEG input; when `ffmpeg` is absent, recordings fall back to raw `.mjpeg`.
- **No built-in TLS (optional token auth available):** Set `PPPP_API_TOKEN` (or `--api-token`) whenever exposing `--lan`, and place the server behind a TLS-terminating reverse proxy for encrypted transport.
- **Offline diagnostics scope:** `diagnose` analyzes only observed lines in supplied log files and explicit configuration arguments; it performs no live network probes and reports `no_data` / `insufficient_data` rather than fabricating metrics.

## Contributing

Hardware reports for new UID prefixes, protocol fixes and tests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues in the tool itself privately, as described in [SECURITY.md](SECURITY.md).

## More tools by @zwanski2019

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents: live bug bounty scope enforced at the hook, the proxy and MCP
- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, release branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): learn bug patterns from a repo's own security fixes and find the unfixed siblings at HEAD
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness (last-byte sync)
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh out-of-band callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with a recon playbook engine and web GUI

## License

MIT © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019)) — see [LICENSE](LICENSE).
