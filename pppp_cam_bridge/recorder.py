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

from .errors import MediaStorageError, redact_text

log = logging.getLogger("pppp_cam_bridge.recorder")

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_STDERR_BYTES = 4096


def _safe_filename(name: str) -> str:
    if not name or "/" in name or "\\" in name or name in (".", "..") or not _SAFE_NAME_RE.match(name):
        raise ValueError(f"Invalid filename: {name!r}")
    return name


class MediaStore:
    """Manages server-side snapshots and live video recordings safely inside a base directory."""

    def __init__(
        self,
        base_dir: str | Path = "./media",
        *,
        max_snapshots: int | None = None,
        max_recordings: int | None = None,
    ) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.snapshots_dir = self.base_dir / "snapshots"
        self.recordings_dir = self.base_dir / "recordings"
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.recordings_dir.mkdir(parents=True, exist_ok=True)
        self.max_snapshots = max_snapshots if (max_snapshots is None or max_snapshots > 0) else None
        self.max_recordings = max_recordings if (max_recordings is None or max_recordings > 0) else None

        self._rec_lock = threading.RLock()
        self._recording = False
        self._rec_path: Path | None = None
        self._rec_started_at: float = 0.0
        self._rec_frames: int = 0
        self._rec_proc: subprocess.Popen[bytes] | None = None
        self._rec_stderr_thread: threading.Thread | None = None
        self._rec_stderr_chunks: list[bytes] = []
        self._rec_stderr_len: int = 0
        self._rec_file: Any = None
        self._rec_format: str = ""
        self.last_error: str | None = None
        self.ffmpeg_path = shutil.which("ffmpeg")

    def _unique_path(self, directory: Path, stem: str, suffix: str) -> Path:
        cand = directory / f"{stem}{suffix}"
        counter = 1
        while cand.exists():
            cand = directory / f"{stem}-{counter}{suffix}"
            counter += 1
        return cand

    # --- Snapshots ----------------------------------------------------------

    def save_snapshot(self, jpeg_bytes: bytes, prefix: str = "snap") -> dict[str, Any]:
        if not jpeg_bytes:
            raise ValueError("Cannot save an empty snapshot")
        safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix)[:24] or "snap"
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
        path = self._unique_path(self.snapshots_dir, f"{safe_prefix}-{ts}", ".jpg")
        path.write_bytes(jpeg_bytes)
        self._enforce_retention(self.snapshots_dir, (".jpg",), self.max_snapshots)
        return self._describe_file(path, kind="snapshot")

    def _enforce_retention(self, directory: Path, suffixes: tuple[str, ...], limit: int | None) -> None:
        if limit is None or limit <= 0:
            return
        files: list[tuple[float, Path]] = []
        for p in directory.iterdir():
            if not (p.is_file() and p.suffix in suffixes):
                continue
            with self._rec_lock:
                if self._recording and self._rec_path == p:
                    continue
            try:
                files.append((p.stat().st_mtime, p))
            except OSError:
                continue
        if len(files) <= limit:
            return
        files.sort(key=lambda item: item[0], reverse=True)
        for _mtime, old_path in files[limit:]:
            try:
                old_path.unlink(missing_ok=True)
            except OSError:
                continue

    def storage_stats(self) -> dict[str, Any]:
        """Return strictly observed local storage and disk-usage statistics."""
        snap_count = 0
        snap_bytes = 0
        for p in self.snapshots_dir.iterdir():
            if p.is_file() and p.suffix == ".jpg":
                try:
                    snap_bytes += p.stat().st_size
                    snap_count += 1
                except OSError:
                    continue
        rec_count = 0
        rec_bytes = 0
        for p in self.recordings_dir.iterdir():
            if p.is_file() and p.suffix in (".mp4", ".mjpeg"):
                try:
                    rec_bytes += p.stat().st_size
                    rec_count += 1
                except OSError:
                    continue
        try:
            usage = shutil.disk_usage(self.base_dir)
            disk_total = usage.total
            disk_free = usage.free
        except OSError:
            disk_total = 0
            disk_free = 0
        return {
            "base_dir": str(self.base_dir),
            "snapshot_count": snap_count,
            "snapshots_bytes": snap_bytes,
            "recording_count": rec_count,
            "recordings_bytes": rec_bytes,
            "disk_total_bytes": disk_total,
            "disk_free_bytes": disk_free,
            "max_snapshots": self.max_snapshots,
            "max_recordings": self.max_recordings,
        }

    def count_snapshots(self) -> int:
        return sum(1 for p in self.snapshots_dir.iterdir() if p.is_file() and p.suffix == ".jpg")

    def list_snapshots(self) -> list[dict[str, Any]]:
        entries: list[tuple[float, Path]] = []
        for p in self.snapshots_dir.glob("*.jpg"):
            try:
                entries.append((p.stat().st_mtime, p))
            except OSError:
                continue
        entries.sort(key=lambda item: item[0], reverse=True)
        result: list[dict[str, Any]] = []
        for _mtime, p in entries[:100]:
            try:
                result.append(self._describe_file(p, kind="snapshot"))
            except OSError:
                continue
        return result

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
            size = 0
            if self._rec_path:
                try:
                    size = self._rec_path.stat().st_size
                except OSError:
                    size = 0
            return {
                "recording": self._recording,
                "filename": self._rec_path.name if self._rec_path else None,
                "format": self._rec_format or ("mp4" if self.ffmpeg_path else "mjpeg"),
                "ffmpeg_available": bool(self.ffmpeg_path),
                "frames": self._rec_frames,
                "elapsed_seconds": elapsed,
                "bytes": size,
                "last_error": self.last_error,
            }

    def _drain_stderr(self, pipe: Any) -> None:
        """Continuously drain ffmpeg stderr so the OS pipe buffer can never deadlock."""
        try:
            while True:
                chunk = pipe.read(1024)
                if not chunk:
                    break
                if self._rec_stderr_len < _MAX_STDERR_BYTES:
                    keep = chunk[: _MAX_STDERR_BYTES - self._rec_stderr_len]
                    self._rec_stderr_chunks.append(keep)
                    self._rec_stderr_len += len(keep)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def start_recording(self, prefix: str = "cam", fps: float = 6.0) -> dict[str, Any]:
        with self._rec_lock:
            if self._recording:
                return self.recording_status()
            safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix)[:24] or "cam"
            ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
            self.last_error = None
            self._rec_stderr_chunks = []
            self._rec_stderr_len = 0

            if self.ffmpeg_path:
                out_path = self._unique_path(self.recordings_dir, f"{safe_prefix}-{ts}", ".mp4")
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
                    proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    )
                    self._rec_proc = proc
                    if proc.stderr is not None:
                        t = threading.Thread(
                            target=self._drain_stderr,
                            args=(proc.stderr,),
                            name="ffmpeg-stderr-drain",
                            daemon=True,
                        )
                        t.start()
                        self._rec_stderr_thread = t
                    self._rec_format = "mp4"
                    self._rec_path = out_path
                except OSError as exc:
                    self.last_error = redact_text(f"ffmpeg failed to start: {exc}")
                    log.warning(
                        "ffmpeg failed to start (%s); falling back to raw .mjpeg",
                        exc,
                        extra={"error_code": "MEDIA_FFMPEG_UNAVAILABLE", "category": "media"},
                    )
                    self._rec_proc = None

            if self._rec_proc is None:
                out_path = self._unique_path(self.recordings_dir, f"{safe_prefix}-{ts}", ".mjpeg")
                try:
                    self._rec_file = out_path.open("wb")
                except OSError as exc:
                    self.last_error = redact_text(f"Cannot open recording file {out_path}: {exc}")
                    raise MediaStorageError(
                        self.last_error,
                        code="MEDIA_WRITE_ERROR",
                        details={"path": str(out_path)},
                    ) from exc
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
                self.last_error = redact_text(f"Recording pipe closed: {exc}")
                log.warning(
                    "Recording pipe closed: %s",
                    exc,
                    extra={"error_code": "MEDIA_RECORDING_PIPE_ERROR", "category": "media"},
                )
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
        stderr_thread = self._rec_stderr_thread
        fh = self._rec_file
        path = self._rec_path
        self._rec_proc = None
        self._rec_stderr_thread = None
        self._rec_file = None

        if proc:
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
                rc = proc.wait(timeout=8.0)
            except Exception:
                proc.kill()
                try:
                    rc = proc.wait(timeout=2.0)
                except Exception:
                    rc = -1
            if stderr_thread:
                stderr_thread.join(timeout=1.5)
            if proc.stderr and not proc.stderr.closed:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
            if rc != 0:
                stderr_text = b"".join(self._rec_stderr_chunks).decode("utf-8", errors="replace").strip()
                if len(stderr_text) > 300:
                    stderr_text = stderr_text[:297] + "..."
                msg = f"ffmpeg exited with code {rc}" + (f": {stderr_text}" if stderr_text else "")
                self.last_error = redact_text(msg)
                log.warning(
                    "%s",
                    self.last_error,
                    extra={"error_code": "MEDIA_RECORDING_PIPE_ERROR", "category": "media"},
                )

        if fh:
            try:
                fh.flush()
                fh.close()
            except OSError:
                pass
        if path and path.exists():
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            if size > 0:
                self._enforce_retention(self.recordings_dir, (".mp4", ".mjpeg"), self.max_recordings)
                return self._describe_file(path, kind="recording")
            path.unlink(missing_ok=True)
        return None

    def count_recordings(self) -> int:
        return sum(1 for p in self.recordings_dir.iterdir() if p.is_file() and p.suffix in (".mp4", ".mjpeg"))

    def list_recordings(self) -> list[dict[str, Any]]:
        entries: list[tuple[float, Path]] = []
        for p in self.recordings_dir.iterdir():
            if not (p.is_file() and p.suffix in (".mp4", ".mjpeg")):
                continue
            try:
                entries.append((p.stat().st_mtime, p))
            except OSError:
                continue
        entries.sort(key=lambda item: item[0], reverse=True)
        result: list[dict[str, Any]] = []
        for _mtime, p in entries[:100]:
            try:
                result.append(self._describe_file(p, kind="recording"))
            except OSError:
                continue
        return result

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
                raise MediaStorageError(
                    "Cannot delete an active recording; stop recording first.",
                    code="MEDIA_ACTIVE_RECORDING",
                    remediation="Stop the active recording before deleting the file.",
                    http_status=409,
                )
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
