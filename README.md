# PPPP Cam Bridge

**Connect, recover lost Device IDs, stream live video, control PTZ, and provision Wi-Fi on budget PPPP/Beken IP cameras (`PTZA`, `PTZD`, `FTYC`, `BATE`, A9/X5) locally from Linux — without dropping your internet connection and without touching any proprietary cloud app.**

Zero external Python dependencies (Python 3.9+ standard library only).

---

## Why This Exists

Budget Wi-Fi PTZ and mini IP cameras (sold under dozens of white-label brands using apps like *YsxLite*, *FtyCamPro*, *HDWifiCamPro*, or *iWFCam*) have four recurring pain points:

1. **Lost carton / unknown Device ID:** You don't know the `XXXX-######-XXXXX` P2P UID or which app works with it.
2. **Connecting to the camera's hotspot kills your internet:** Joining the camera's open AP normally disconnects your laptop from your router.
3. **Stateful firewalls silently break discovery:** PPPP cameras listen for `LAN_SEARCH` on UDP `32108` but reply from a **random high UDP source port** (e.g. `51979`). Standard tools silently time out under `ufw`, `firewalld`, or `nftables`.
4. **Forced cloud apps:** Setting up Wi-Fi or viewing live video normally requires registering with an unverified mobile app.

**PPPP Cam Bridge** solves all four:

- **Zero-downtime dual-Wi-Fi bridge (`wifi-up` / `wifi-down`):** On adapters that support dual-STA concurrency (e.g. modern Intel `iwlwifi` AX200/AX210/BE200), creates an unmanaged virtual interface (`wlan_cam`), connects to the camera's 2.4 GHz AP while keeping your primary Wi-Fi on 5 GHz internet, and acquires a DHCP address via raw sockets without touching your default route or DNS.
- **Firewall-safe discovery:** Catches the camera's random-port `PUNCH_PKT` reply via a brief `AF_PACKET` listener when run with `sudo` (`CAP_NET_RAW`), then immediately completes the handshake over a regular UDP socket — opening a normal stateful conntrack entry without modifying any `ufw`/`nftables` rules.
- **Local browser console (`serve`):** Live MJPEG stream (`/stream.mjpg`), JPEG snapshots (`/snapshot.jpg`), hold-to-move PTZ D-pad + keyboard arrows, resolution/flip/light/IR controls, clock sync, Device ID copy, and 2.4 GHz home Wi-Fi provisioning directly from your browser.

---

## Requirements

- **Linux** with Python 3.9+
- `iw`, `ip` (`iproute2`), and `nmcli` (NetworkManager) for the dual-Wi-Fi bridge
- For simultaneous internet + camera AP connection: a Wi-Fi card advertising `#{ managed } <= 2` and `#channels <= 2` in `iw list` (check with `pppp-cam-bridge check`)
- `sudo` for creating the virtual Wi-Fi interface and firewall-safe raw discovery (not required if the camera is already on your LAN and UDP replies aren't blocked)

---

## Quick Start

```bash
git clone https://github.com/zwanski2019/pppp-cam-bridge.git
cd pppp-cam-bridge

# 1. Check if your Wi-Fi adapter supports dual-STA concurrency
python3 -m pppp_cam_bridge check

# 2. Scan nearby open camera hotspots
python3 -m pppp_cam_bridge scan

# 3. Connect to the camera AP without losing internet, start the browser console, and open it
sudo python3 -m pppp_cam_bridge serve --auto-wifi --open
```

Then open **http://127.0.0.1:4000/** in your browser!

### Recover a Lost Device ID / Firmware Info Only

```bash
sudo python3 -m pppp_cam_bridge wifi-up
sudo python3 -m pppp_cam_bridge info
```

Example output:

```text
Device ID (dashed)  : PTZA-123456-ABCDE
Device ID (compact) : PTZA123456ABCDE
Camera Endpoint     : 192.168.238.1:51979
Authenticated       : True (admin)
Firmware            : 2.2.15.93
```

### Move the Camera to Your 2.4 GHz Home Wi-Fi (No Cloud App)

Either use the **Move Camera to Home Wi-Fi** panel in the web UI, or from the CLI:

```bash
sudo python3 -m pppp_cam_bridge pair --ssid "YOUR_2_4GHZ_WIFI" --wifi-password "YOUR_PASSWORD"
```

> **Note:** These cameras only support **2.4 GHz** Wi-Fi networks.

### Clean Up the Virtual Interface When Done

```bash
sudo python3 -m pppp_cam_bridge wifi-down
```

---

## Optional Editable Install

```bash
pip install --no-build-isolation -e .
pppp-cam-bridge --help
```

---

## HTTP Endpoints

When running `serve` (default `http://127.0.0.1:4000`):

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Browser dashboard (live stream, PTZ, Device ID, Wi-Fi setup) |
| `/stream.mjpg` | `GET` | Live `multipart/x-mixed-replace` MJPEG video stream (works in browsers, VLC, ffplay, Home Assistant) |
| `/snapshot.jpg` | `GET` | Latest JPEG frame (`?download=1` triggers file download) |
| `/api/info` | `GET` | JSON camera identity, firmware, FPS, and bridge state |
| `/api/wifi/scan` | `GET` | Trigger 2.4 GHz Wi-Fi scan on the camera |
| `/api/ptz` | `POST` | `{"direction": "up|down|left|right|center|stop", "mode": "start|stop|step"}` |
| `/api/video` | `POST` | `{"resolution": "qvga|vga|hd|fd|ud", "rotate": "normal|h|v|hv"}` |
| `/api/light` | `POST` | Toggle white fill LED |
| `/api/ir` | `POST` | Toggle IR cut filter |
| `/api/sync-clock` | `POST` | Sync camera RTC and timezone to host clock |
| `/api/wifi/pair` | `POST` | `{"ssid": "...", "password": "...", "channel": 6}` |
| `/api/reboot` | `POST` | Reboot camera |

---

## Protocol Credits & Prior Art

The PPPP Binary protocol command IDs, `xq` byte-rotation cipher, PTZ passthrough framing, and 264-byte Wi-Fi provisioning structures build on the community reverse-engineering work in:

- [devbis/aiopppp](https://github.com/devbis/aiopppp) & [DevLn/aiopppp](https://github.com/DevLn/aiopppp)
- [DavidVentura/cam-reverse](https://github.com/DavidVentura/cam-reverse)

---

## Security & Safety Notes

- The web server binds to `127.0.0.1` by default so your camera feed and controls are **not** exposed to the LAN unless you explicitly pass `--host 0.0.0.0`.
- Only connect to cameras you own or have explicit authorization to manage.
- Runtime NetworkManager isolation is written to `/run/NetworkManager/conf.d/` (ephemeral tmpfs — never touches `/etc`) and removed cleanly by `wifi-down`.

## License

MIT
