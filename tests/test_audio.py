"""Unit tests for pure-Python G.711 A-law/u-law audio codecs and WAV streaming header."""

import struct
import unittest

from pppp_cam_bridge.audio import (
    build_streaming_wav_header,
    decode_alaw,
    decode_g711,
    decode_ulaw,
    encode_alaw,
    encode_ulaw,
)


class AudioCodecTests(unittest.TestCase):
    def test_alaw_roundtrip_silence_and_tone(self) -> None:
        samples = [0, 500, -500, 4000, -4000, 16000, -16000]
        pcm = struct.pack(f"<{len(samples)}h", *samples)
        enc = encode_alaw(pcm)
        self.assertEqual(len(enc), len(samples))
        dec = decode_alaw(enc)
        self.assertEqual(len(dec), len(pcm))
        out = struct.unpack(f"<{len(samples)}h", dec)
        for orig, got in zip(samples, out):
            # G.711 logarithmic quantization tolerance
            self.assertLessEqual(abs(orig - got), max(32, abs(orig) * 0.08))

    def test_ulaw_roundtrip(self) -> None:
        samples = [0, 300, -300, 3000, -3000, 12000, -12000]
        pcm = struct.pack(f"<{len(samples)}h", *samples)
        enc = encode_ulaw(pcm)
        dec = decode_ulaw(enc)
        out = struct.unpack(f"<{len(samples)}h", dec)
        for orig, got in zip(samples, out):
            self.assertLessEqual(abs(orig - got), max(32, abs(orig) * 0.08))

    def test_decode_g711_dispatch(self) -> None:
        raw = bytes(range(16))
        self.assertEqual(decode_g711(raw, "alaw"), decode_alaw(raw))
        self.assertEqual(decode_g711(raw, "ulaw"), decode_ulaw(raw))
        self.assertEqual(decode_g711(raw, "ULAW"), decode_ulaw(raw))
        with self.assertRaises(ValueError):
            decode_g711(raw, "opus")

    def test_streaming_wav_header(self) -> None:
        hdr = build_streaming_wav_header(sample_rate=8000, channels=1, bits_per_sample=16)
        self.assertEqual(len(hdr), 44)
        self.assertEqual(hdr[0:4], b"RIFF")
        self.assertEqual(hdr[8:12], b"WAVE")
        self.assertEqual(hdr[12:16], b"fmt ")
        self.assertEqual(hdr[36:40], b"data")
        audio_fmt, channels, rate, byte_rate, block_align, bps = struct.unpack_from("<HHIIHH", hdr, 20)
        self.assertEqual((audio_fmt, channels, rate, byte_rate, block_align, bps), (1, 1, 8000, 16000, 2, 16))
        with self.assertRaises(ValueError):
            build_streaming_wav_header(sample_rate=0)
        with self.assertRaises(ValueError):
            build_streaming_wav_header(channels=3)
        with self.assertRaises(ValueError):
            build_streaming_wav_header(bits_per_sample=12)


if __name__ == "__main__":
    unittest.main()
