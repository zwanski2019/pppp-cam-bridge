# Changelog

All notable changes to `pppp-cam-bridge` are documented in this file.

## [0.3.0] - 2026-12-24

### Added
- **XOR1 transport encryption support (`protocol.py`, `pppp.py`):** Pure-Python `xor1_encode` / `xor1_decode` rolling-table transport cipher with automatic plain vs XOR1 detection, unlocking newer 2024–2026 `DGB`/`DGOK`/`DGOA`/`A9`/`X5` PPPP firmwares.
- **Offline log diagnostics (`diagnose` CLI & `diagnostics.py`):** Strictly offline analysis of existing application logs (standard text, JSONL, `systemd`/`journalctl`, and Docker Compose formats from files or stdin) with per-minute observed error timelines, deterministic JSON (schema `1.0`) and human-readable reports, observed lifecycle metrics, error pattern & flapping detection, optional `--redact-uids`, `--fail-on`, and offline `--validate-config` / `--config-file`.
- **Structured error taxonomy & redacting logging (`errors.py`):** Machine-readable error codes, categories, remediation hints (`BridgeError` hierarchy), idempotent credential/ticket redaction across logs, API responses, and diagnostic reports, plus global `--log-format text|json` and `--log-file` options.
- **Real-time observability & NVR ecosystem (`server.py`, `diagnostics.py`):**
  - `GET /api/events` (Server-Sent Events pushing live `info` + `diagnostics` updates)
  - `GET /metrics` (Prometheus / OpenMetrics text exposition)
  - `GET /healthz` (`?strict=1` container/service readiness check + Docker `HEALTHCHECK`)
  - `GET /api/diagnostics`, `GET /api/diagnostics/bundle.json`, and strictly offline `POST /api/diagnostics/analyze`
  - `GET /go2rtc.yml` and `GET /frigate.yml` ready-to-use NVR configurations
  - `POST /api/reconnect` and Binary PPPP PTZ presets (`POST /api/ptz/preset`, slots `1..8`)
- **Broadcast-style optical web console (`web/index.html`, `web/app.css`, `web/app.js`):** Redesigned monitor-first instrument UI with zero inline scripts/styles, strict CSP (`script-src 'self'; style-src 'self'`), live observed FPS/motion Canvas sparkline, real-time SSE telemetry strip, actionable offline viewfinder overlay, PTZ presets (`P1–P4`), keyboard shortcuts (`?`), inline reboot safeguard, Home Assistant/go2rtc/Frigate snippet switcher, and full `Diag` tab (live diagnostics, bundle download, and offline log analyzer with timeline bars).
- **Web security hardening (`server.py`, `cli.py`):** Strict CSP, `Sec-Fetch-Site` + `Origin` CSRF blocking on `POST`/`DELETE`, per-IP sliding-window rate limiting (`429 Retry-After`), and optional `--api-token` / `PPPP_API_TOKEN` Bearer + `HttpOnly; SameSite=Lax` cookie session auth (`POST /api/auth/session`).
- **Centralized configuration validation & storage controls (`config.py`, `recorder.py`):** Strict validation for ports, hosts, IPv4 targets, Linux interface names, BSSID/frequency, timeouts, FPS, Wi-Fi channels/byte lengths, and camera video parameters; `PPPP_CAM_PASSWORD` / `PPPP_WIFI_PASSWORD` / `PPPP_API_TOKEN` env var support; `storage_stats()` disk telemetry and optional `--max-snapshots` / `--max-recordings` retention caps.
- **Modular protocol layer (`protocol.py`):** Extracted stateless PPPP wire constants, `xq`/`xor1` ciphers, UID/status/Wi-Fi codecs, Binary ACK status descriptions, and motion scoring from `pppp.py` while re-exporting all public symbols from `pppp.py` for full backward compatibility.
- **HTTP `Range` streaming:** `/recordings/<name>` and `/captures/<name>` stream in 64 KiB chunks with `206 Partial Content` / `416` handling instead of loading entire files into RAM.
- **Expanded automated test suite:** Added 57 new unit and localhost loopback integration tests (78 total) covering XOR1 transport, Binary+JSON session auth, errors/redaction, config validation, offline diagnostics, Prometheus metrics, SSE, CSRF, rate limiting, token auth, recorder pipe safety & retention, Wi-Fi parsing/validation, and CLI workflows.
- **Documentation & community files:** README badges, install instructions, offline diagnostics guide, Known Limitations section, `SECURITY.md`, issue forms, PR template, social preview, and CI package entry-point check.

### Changed
- `PpppCameraClient` verifies Binary (`ACK_SYSTEM_USER_CHK` with symbolic `BINARY_ACK_STATUS_CODES`) and JSON (`check_user`) login responses before starting streams, uses bounded exponential reconnect backoff (`1.5s..15s`, interruptible by `reconnect()`), and tracks strictly observed packet/frame/drop/corrupt/bitrate telemetry.
- Fixed JSON white-light command name to documented camelCase `"set_whiteLight"` and captured extra `get_parms` fields (`signal`, `bat_status`, `rotmir`, `mcu_version`).
- `sync_clock()` returns `supported` and `synced` flags and honestly reports `supported: false, synced: false` on JSON PPPP cameras instead of silently returning success.
- Hardened `systemd/pppp-cam-bridge.service` (`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ReadWritePaths`) and fixed `Dockerfile` build + `HEALTHCHECK`.
- `LICENSE` copyright line updated to "Mohamed Zwanski".

### Fixed
- **Security (XSS & CSP):** Replaced all dynamic `innerHTML` usage with safe DOM APIs (`textContent` / `createElement`) and externalized CSS/JS so strict `script-src 'self'; style-src 'self'` CSP enforces zero inline execution.
- **Security (Credential hygiene):** Redacted sensitive fields (`pwd`, `wifipwd`, tokens) from JSON `get_parms` (`status.raw_json`), stopped logging raw session tickets, sanitized decoded UIDs and `Content-Disposition` headers, and added `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options` headers.
- **Security (Path traversal / NM config injection):** Enforced strict Linux `iface` name validation across `wifi.py`, `pppp.py`, and `cli.py`.
- **Deadlock & FD leak:** Drained `ffmpeg` stderr asynchronously into a bounded buffer in `recorder.py` and always closed pipes on finalize.
- **Shutdown CPU spin-loop:** `/stream.mjpg`, `/audio.wav`, and `/api/events` exit promptly when `client.stop()` is called; `serve` stops the camera client before closing the HTTP server; `record` finalizes active recordings on `KeyboardInterrupt`.
- **Non-root `CAP_NET_RAW`:** Enabled `AF_PACKET` discovery by attempting raw socket creation directly (with clean `PermissionError` fallback and socket-close on `bind()` failure) instead of checking `os.geteuid() == 0`.
- **Protocol & Wi-Fi correctness:** Fixed multi-PHY overwrite in `get_primary_wifi_info()`, bounds checks in `parse_dhcp_packet()`, `/31`–`/32` prefix handling in `get_iface_state()`, missing OS binary handling (`iw`/`ip`/`nmcli`), fractional/negative timezone formatting in `parse_dev_status()`, concurrent waiter overwrite race, out-of-order video boundary insertion, unbounded `_video_chunks` growth, JSON DRW length slicing, 1-second recording filename collisions, and oversized/non-object JSON request handling (`413`/`400`).

### Known Limitations
- Dual-STA Wi-Fi bridging (`wifi-up`/`wifi-down`) is Linux-only and requires a driver advertising `managed <= 2` with `#channels <= 2`.
- Firewall-safe `AF_PACKET` discovery requires `CAP_NET_RAW` (or `sudo`).
- Built-in QR encoder supports ISO/IEC 18004 Versions 1–4 (max 62 UTF-8 bytes).
- Clock sync and PTZ presets are supported on Binary PPPP cameras only; MP4 recording requires `ffmpeg` with `libx264` (video-only).
- Built-in HTTP server does not terminate TLS (use optional `--api-token` / `PPPP_API_TOKEN` and a TLS reverse proxy for untrusted networks).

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
