"""Local snapshot gallery and live video recording (MP4 via ffmpeg or raw MJPEG fallback)."""

from __future__ import annotations

import datetime
import logging
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("pppp_cam_bridge.recorder")

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _safe_filename(name: str) -> str:
    if not name or "/" in name or "\\" in name or name in (".", "..") or not _SAFE_NAME_RE.match(name):
        raise ValueError(f"Invalid filename: {name!r}")
    return name


class MediaStore:
    """Manages server-side snapshots and live video recordings safely inside a base directory."""

    def __init__(self, base_dir: str | Path = "./media") -> None:
        self.base_dir = Path(base_dir).resolve()
        self.snapshots_dir = self.base_dir / "snapshots"
        self.recordings_dir = self.base_dir / "recordings"
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.recordings_dir.mkdir(parents=True, exist_ok=True)

        self._rec_lock = threading.RLock()
        self._recording = False
        self._rec_path: Path | None = None
        self._rec_started_at: float = 0.0
        self._rec_frames: int = 0
        self._rec_proc: subprocess.Popen[bytes] | None = None
        self._rec_file: Any = None
        self._rec_format: str = ""
        self.ffmpeg_path = shutil.which("ffmpeg")

    # --- Snapshots ----------------------------------------------------------

    def save_snapshot(self, jpeg_bytes: bytes, prefix: str = "snap") -> dict[str, Any]:
        safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix)[:24] or "snap"
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
        name = f"{safe_prefix}-{ts}.jpg"
        path = self.snapshots_dir / name
        path.write_bytes(jpeg_bytes)
        return self._describe_file(path, kind="snapshot")

    def list_snapshots(self) -> list[dict[str, Any]]:
        files = sorted(self.snapshots_dir.glob("*.jpg"), key=lambda p: p.stat().st_mtime, reverse=True)
        return [self._describe_file(p, kind="snapshot") for p in files[:100]]

    def get_snapshot_path(self, name: str) -> Path:
        safe = _safe_filename(name)
        path = (self.snapshots_dir / safe).resolve()
        if path.parent != self.snapshots_dir or not path.is_file():
            raise FileNotFoundError(safe)
        return path

    def delete_snapshot(self, name: str) -> bool:
        path = self.get_snapshot_path(name)
        path.unlink()
        return True

    # --- Live Recording -----------------------------------------------------

    def is_recording(self) -> bool:
        with self._rec_lock:
            return self._recording

    def recording_status(self) -> dict[str, Any]:
        with self._rec_lock:
            elapsed = round(time.monotonic() - self._rec_started_at, 1) if self._recording else 0.0
            size = self._rec_path.stat().st_size if (self._rec_path and self._rec_path.exists()) else 0
            return {
                "recording": self._recording,
                "filename": self._rec_path.name if self._rec_path else None,
                "format": self._rec_format or ("mp4" if self.ffmpeg_path else "mjpeg"),
                "ffmpeg_available": bool(self.ffmpeg_path),
                "frames": self._rec_frames,
                "elapsed_seconds": elapsed,
                "bytes": size,
            }

    def start_recording(self, prefix: str = "cam", fps: float = 6.0) -> dict[str, Any]:
        with self._rec_lock:
            if self._recording:
                return self.recording_status()
            safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix)[:24] or "cam"
            ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

            if self.ffmpeg_path:
                out_path = self.recordings_dir / f"{safe_prefix}-{ts}.mp4"
                rate = max(1.0, min(float(fps or 6.0), 30.0))
                cmd = [
                    self.ffmpeg_path,
                    "-y",
                    "-loglevel",
                    "error",
                    "-f",
                    "mjpeg",
                    "-framerate",
                    f"{rate:.1f}",
                    "-i",
                    "pipe:0",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "veryfast",
                    "-pix_fmt",
                    "yuv420p",
                    "-movflags",
                    "+faststart",
                    str(out_path),
                ]
                try:
                    self._rec_proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    )
                    self._rec_format = "mp4"
                    self._rec_path = out_path
                except OSError as exc:
                    log.warning("ffmpeg failed to start (%s); falling back to raw .mjpeg", exc)
                    self._rec_proc = None

            if self._rec_proc is None:
                out_path = self.recordings_dir / f"{safe_prefix}-{ts}.mjpeg"
                self._rec_file = out_path.open("wb")
                self._rec_format = "mjpeg"
                self._rec_path = out_path

            self._recording = True
            self._rec_started_at = time.monotonic()
            self._rec_frames = 0
            log.info("Started %s recording -> %s", self._rec_format, self._rec_path)

        return self.recording_status()

    def write_frame(self, jpeg_bytes: bytes) -> None:
        with self._rec_lock:
            if not self._recording:
                return
            try:
                if self._rec_proc and self._rec_proc.stdin:
                    self._rec_proc.stdin.write(jpeg_bytes)
                    self._rec_proc.stdin.flush()
                elif self._rec_file:
                    self._rec_file.write(jpeg_bytes)
                self._rec_frames += 1
            except (BrokenPipeError, OSError) as exc:
                log.warning("Recording pipe closed: %s", exc)
                self._finalize_locked()

    def stop_recording(self) -> dict[str, Any]:
        with self._rec_lock:
            if not self._recording:
                return {"recording": False, "saved": None}
            saved = self._finalize_locked()
            return {"recording": False, "saved": saved}

    def _finalize_locked(self) -> dict[str, Any] | None:
        self._recording = False
        proc = self._rec_proc
        fh = self._rec_file
        path = self._rec_path
        self._rec_proc = None
        self._rec_file = None

        if proc:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=8.0)
            except Exception:
                proc.kill()
        if fh:
            try:
                fh.flush()
                fh.close()
            except OSError:
                pass
        if path and path.exists() and path.stat().st_size > 0:
            return self._describe_file(path, kind="recording")
        if path and path.exists() and path.stat().st_size == 0:
            path.unlink(missing_ok=True)
        return None

    def list_recordings(self) -> list[dict[str, Any]]:
        files = sorted(
            [p for p in self.recordings_dir.iterdir() if p.is_file() and p.suffix in (".mp4", ".mjpeg")],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return [self._describe_file(p, kind="recording") for p in files[:100]]

    def get_recording_path(self, name: str) -> Path:
        safe = _safe_filename(name)
        path = (self.recordings_dir / safe).resolve()
        if path.parent != self.recordings_dir or not path.is_file():
            raise FileNotFoundError(safe)
        return path

    def delete_recording(self, name: str) -> bool:
        path = self.get_recording_path(name)
        with self._rec_lock:
            if self._recording and self._rec_path == path:
                raise RuntimeError("Cannot delete an active recording; stop recording first.")
        path.unlink()
        return True

    @staticmethod
    def _describe_file(path: Path, kind: str) -> dict[str, Any]:
        st = path.stat()
        return {
            "name": path.name,
            "kind": kind,
            "bytes": st.st_size,
            "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "url": f"/{'captures' if kind == 'snapshot' else 'recordings'}/{path.name}",
        }
