# Changelog

All notable changes to `pppp-cam-bridge` are documented in this file.

## [Unreleased] - 2026-12-21

### Added
- README: badges, install section (`pipx` / `uv tool install` from GitHub), CLI demo, "How it works", links to sibling tools.
- `SECURITY.md`, issue forms, PR template and social preview image.
- CI step that installs the package and runs the `pppp-cam-bridge` entry point.

### Changed
- LICENSE copyright line now reads "Mohamed Zwanski".

## [0.2.0] - 2026-12-18

### Added
- **Multi-protocol support (`auto`, `binary`, `json`):** Auto-detects Binary PPPP (`PTZA`, `PTZD`, `FTYC`, `BATE`, `TBAT`) and JSON PPPP (`DGOK`, `DGOA`, `DGB`, `DBG`) cameras with per-family default credentials and companion mobile app hints.
- **Zero-config LAN & multi-camera discovery (`discover`):** Automatically scans active LAN and bridge interfaces (`--camera-ip auto` is now the default for `serve`, `info`, `snapshot`, `record`, and `pair`).
- **Live G.711 Audio streaming (`/audio.wav`):** Dependency-free pure-Python 8 kHz G.711 A-law and μ-law decoder (works on Python 3.9–3.14+ without `audioop`) with on-demand ref-counted camera audio start/stop, handling both DRW Channel 2 and muxed Channel 1 (`0x06`) audio packets.
- **Local Video Recording & Snapshot Gallery:** Live MJPEG-to-H.264 MP4 recording (via `ffmpeg`, with pure-Python `.mjpeg` fallback), server-side snapshot gallery (`/api/snapshots`, `/api/recordings`), plus new `snapshot` and `record` CLI subcommands.
- **Zero-dependency ISO/IEC 18004 QR Code Generator (`qr.py`, `/api/qr.svg`, `qr` CLI):** Generates scannable SVG and terminal QR codes for lost-box camera Device IDs and `--lan` mobile Safari access URLs.
- **Image Tuning, PTZ Patrol & Motion Telemetry:** Brightness/contrast/saturation/sharpness sliders, horizontal/vertical PTZ patrol + WASD/Arrow/Space keyboard controls, and lightweight frame-delta motion activity scoring.
- **Home Assistant & VLC Integration Tab:** Copy-ready MJPEG, Snapshot, and Audio WAV URLs plus a Home Assistant `mjpeg` camera YAML snippet.
- **Deployment templates:** `Dockerfile`, `docker-compose.yml`, and `systemd/pppp-cam-bridge.service`.

### Fixed
- Fixed `UnboundLocalError` on `pkt_epoch` when 16-bit video DRW packet counters wrapped past `0xFFFF` after ~10 minutes of continuous streaming.
- Paused live video briefly during Wi-Fi scanning/provisioning on single-radio Beken chips so scans reply reliably.

## [0.1.0] - 2026-12-18

### Added
- Initial release with zero-downtime dual-STA Linux Wi-Fi bridge (`wifi-up`/`wifi-down`), firewall-safe `AF_PACKET` PPPP discovery, live MJPEG viewer, PTZ controls, clock sync, and local 264-byte Wi-Fi provisioning.
