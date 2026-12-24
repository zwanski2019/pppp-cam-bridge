"""Unit tests for MediaStore snapshots, recording safety, and ffmpeg pipe handling."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from pppp_cam_bridge.errors import MediaStorageError
from pppp_cam_bridge.recorder import MediaStore

FAKE_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + (b"\x00" * 32) + b"\xff\xd9"


class RecorderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = MediaStore(base_dir=Path(self.tmp.name))
        self.store.ffmpeg_path = None

    def tearDown(self) -> None:
        self.store.stop_recording()
        self.tmp.cleanup()

    def test_empty_snapshot_rejected_and_counts_accurate(self) -> None:
        with self.assertRaises(ValueError):
            self.store.save_snapshot(b"")

        self.store.save_snapshot(FAKE_JPEG, prefix="cam")
        self.store.save_snapshot(FAKE_JPEG, prefix="cam")
        self.assertEqual(self.store.count_snapshots(), 2)
        self.assertEqual(len(self.store.list_snapshots()), 2)

    def test_back_to_back_recordings_do_not_collide(self) -> None:
        s1 = self.store.start_recording(prefix="cam")
        self.store.write_frame(FAKE_JPEG)
        r1 = self.store.stop_recording()

        s2 = self.store.start_recording(prefix="cam")
        self.store.write_frame(FAKE_JPEG)
        r2 = self.store.stop_recording()

        self.assertNotEqual(s1["filename"], s2["filename"])
        self.assertIsNotNone(r1["saved"])
        self.assertIsNotNone(r2["saved"])
        self.assertEqual(self.store.count_recordings(), 2)

    def test_empty_recording_cleans_up_zero_byte_file(self) -> None:
        self.store.start_recording(prefix="empty")
        res = self.store.stop_recording()
        self.assertIsNone(res["saved"])
        self.assertEqual(self.store.count_recordings(), 0)

    def test_delete_active_recording_raises_conflict(self) -> None:
        st = self.store.start_recording(prefix="active")
        self.store.write_frame(FAKE_JPEG)
        with self.assertRaises(MediaStorageError) as ctx:
            self.store.delete_recording(st["filename"])
        self.assertEqual(ctx.exception.http_status, 409)
        self.store.stop_recording()

    def test_ffmpeg_startup_failure_falls_back_to_mjpeg(self) -> None:
        self.store.ffmpeg_path = "/nonexistent/ffmpeg-binary-xyz"
        st = self.store.start_recording(prefix="fb")
        self.assertEqual(st["format"], "mjpeg")
        self.assertTrue(st["recording"])
        self.assertIsNotNone(self.store.last_error)
        self.store.write_frame(FAKE_JPEG)
        res = self.store.stop_recording()
        self.assertIsNotNone(res["saved"])
        self.assertTrue(res["saved"]["name"].endswith(".mjpeg"))

    def test_ffmpeg_heavy_stderr_does_not_deadlock(self) -> None:
        # Use a tiny Python helper script posing as ffmpeg that floods >128 KiB to stderr and exits 1
        fake_ffmpeg = Path(self.tmp.name) / "fake_ffmpeg.py"
        fake_ffmpeg.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "sys.stdin.buffer.read()\n"
            "sys.stderr.write('E' * 131072 + '\\nSimulated encoder error\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        fake_ffmpeg.chmod(0o755)
        self.store.ffmpeg_path = str(fake_ffmpeg)

        st = self.store.start_recording(prefix="stderrtest")
        self.assertEqual(st["format"], "mp4")
        self.store.write_frame(FAKE_JPEG)
        # Must finalize promptly without deadlocking on the stderr pipe
        self.store.stop_recording()
        self.assertIsNotNone(self.store.last_error)
        self.assertIn("exited with code 1", self.store.last_error)

    def test_storage_stats_and_retention_pruning(self) -> None:
        store = MediaStore(base_dir=Path(self.tmp.name) / "ret", max_snapshots=2, max_recordings=1)
        store.ffmpeg_path = None
        for _ in range(4):
            store.save_snapshot(FAKE_JPEG, prefix="ret")
        self.assertEqual(store.count_snapshots(), 2)

        store.start_recording(prefix="r1")
        store.write_frame(FAKE_JPEG)
        store.stop_recording()
        store.start_recording(prefix="r2")
        store.write_frame(FAKE_JPEG)
        store.stop_recording()
        self.assertEqual(store.count_recordings(), 1)

        stats = store.storage_stats()
        self.assertEqual(stats["snapshot_count"], 2)
        self.assertEqual(stats["recording_count"], 1)
        self.assertGreater(stats["disk_total_bytes"], 0)
        self.assertGreater(stats["snapshots_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
