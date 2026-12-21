# Contributing to PPPP Cam Bridge

Contributions, hardware reports, and protocol fixes for new camera prefixes are welcome!

## Development Setup

Zero external Python dependencies are required:

```bash
git clone https://github.com/zwanski2019/pppp-cam-bridge.git
cd pppp-cam-bridge
python3 -m unittest discover -s tests -v
```

## Reporting New Camera Prefixes

If you test `pppp-cam-bridge` on a new camera prefix (e.g. `PTZD`, `BATE`, `DGOK`, `FTYC`), please include:

1. Output of `sudo python3 -m pppp_cam_bridge info --json` (**redact the middle 6 serial digits and 5-letter suffix** before posting publicly!).
2. Which features worked (video, audio codec A-law/μ-law, PTZ, light, IR, Wi-Fi provisioning).
3. Your Linux kernel & Wi-Fi driver (`readlink -f /sys/class/net/<iface>/device/driver`) if reporting a dual-STA issue.

## Pull Request Checklist

- Keep runtime dependencies strictly to the Python 3.9+ standard library (optional binaries like `ffmpeg` must degrade gracefully).
- Never commit real camera UIDs, home Wi-Fi SSIDs, passwords, or hardware MAC addresses.
- Add unit tests under `tests/` and verify `python3 -m unittest discover -s tests -v` passes.
- Check the packaged entry point still works: `pip install . && pppp-cam-bridge --help`.
- Security issues in the tool itself: report privately, see [SECURITY.md](SECURITY.md).
