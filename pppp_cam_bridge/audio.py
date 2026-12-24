"""Pure-Python G.711 (A-law & u-law) audio codecs and streaming WAV helper.

PPP cameras typically carry live microphone audio as 8 kHz 8-bit G.711 A-law
(or u-law on some firmwares). Because ``audioop`` was removed in Python 3.13,
we decode directly with precomputed 256-entry lookup tables (zero dependencies,
works on Python 3.9 through 3.14+).
"""

from __future__ import annotations

import struct

_SIGN_BIT = 0x80
_QUANT_MASK = 0x0F
_SEG_SHIFT = 4
_SEG_MASK = 0x70
_SEG_AEND = (0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF)
_SEG_UEND = (0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF)
_BIAS = 0x84
_CLIP = 8159


def _alaw2linear(a_val: int) -> int:
    a_val ^= 0x55
    t = (a_val & _QUANT_MASK) << 4
    seg = (a_val & _SEG_MASK) >> _SEG_SHIFT
    if seg == 0:
        t += 8
    elif seg == 1:
        t += 0x108
    else:
        t = (t + 0x108) << (seg - 1)
    return t if (a_val & _SIGN_BIT) else -t


def _ulaw2linear(u_val: int) -> int:
    u_val = (~u_val) & 0xFF
    t = ((u_val & _QUANT_MASK) << 3) + _BIAS
    t <<= (u_val & _SEG_MASK) >> _SEG_SHIFT
    return (_BIAS - t) if (u_val & _SIGN_BIT) else (t - _BIAS)


def _search(val: int, table: tuple[int, ...]) -> int:
    for idx, bound in enumerate(table):
        if val <= bound:
            return idx
    return len(table)


def _linear2alaw(pcm_val: int) -> int:
    pcm_val >>= 3
    if pcm_val >= 0:
        mask = 0xD5
    else:
        mask = 0x55
        pcm_val = -pcm_val - 1
    seg = _search(pcm_val, _SEG_AEND)
    if seg >= 8:
        return 0x7F ^ mask
    aval = seg << _SEG_SHIFT
    if seg < 2:
        aval |= (pcm_val >> 1) & _QUANT_MASK
    else:
        aval |= (pcm_val >> seg) & _QUANT_MASK
    return aval ^ mask


def _linear2ulaw(pcm_val: int) -> int:
    pcm_val >>= 2
    if pcm_val < 0:
        pcm_val = -pcm_val
        mask = 0x7F
    else:
        mask = 0xFF
    if pcm_val > _CLIP:
        pcm_val = _CLIP
    pcm_val += _BIAS >> 2
    seg = _search(pcm_val, _SEG_UEND)
    if seg >= 8:
        return 0x7F ^ mask
    uval = (seg << 4) | ((pcm_val >> (seg + 1)) & 0x0F)
    return (uval ^ mask) & 0xFF


# Precomputed lookup tables mapping each G.711 byte -> little-endian int16 bytes
_ALAW_TO_PCM16: tuple[bytes, ...] = tuple(struct.pack("<h", _alaw2linear(i)) for i in range(256))
_ULAW_TO_PCM16: tuple[bytes, ...] = tuple(struct.pack("<h", _ulaw2linear(i)) for i in range(256))


def decode_alaw(data: bytes) -> bytes:
    """Decode G.711 A-law bytes into signed 16-bit little-endian PCM."""
    tbl = _ALAW_TO_PCM16
    return b"".join(tbl[b] for b in data)


def decode_ulaw(data: bytes) -> bytes:
    """Decode G.711 u-law bytes into signed 16-bit little-endian PCM."""
    tbl = _ULAW_TO_PCM16
    return b"".join(tbl[b] for b in data)


def encode_alaw(pcm16: bytes) -> bytes:
    """Encode signed 16-bit little-endian PCM bytes into G.711 A-law."""
    count = len(pcm16) // 2
    samples = struct.unpack(f"<{count}h", pcm16[: count * 2])
    return bytes(_linear2alaw(s) for s in samples)


def encode_ulaw(pcm16: bytes) -> bytes:
    """Encode signed 16-bit little-endian PCM bytes into G.711 u-law."""
    count = len(pcm16) // 2
    samples = struct.unpack(f"<{count}h", pcm16[: count * 2])
    return bytes(_linear2ulaw(s) for s in samples)


def decode_g711(data: bytes, codec: str = "alaw") -> bytes:
    key = (codec or "").strip().lower()
    if key == "ulaw":
        return decode_ulaw(data)
    if key == "alaw":
        return decode_alaw(data)
    raise ValueError(f"Unsupported G.711 codec: {codec!r} (expected 'alaw' or 'ulaw')")


def build_streaming_wav_header(
    sample_rate: int = 8000,
    channels: int = 1,
    bits_per_sample: int = 16,
) -> bytes:
    """Build a 44-byte RIFF/WAVE PCM header sized for continuous HTTP audio streaming."""
    if sample_rate <= 0:
        raise ValueError(f"sample_rate must be positive, got {sample_rate}")
    if channels not in (1, 2):
        raise ValueError(f"channels must be 1 or 2, got {channels}")
    if bits_per_sample not in (8, 16, 24, 32):
        raise ValueError(f"bits_per_sample must be one of (8, 16, 24, 32), got {bits_per_sample}")
    byte_rate = sample_rate * channels * (bits_per_sample // 8)
    block_align = channels * (bits_per_sample // 8)
    # 0x7FFFFFF0 is the largest safe positive signed 32-bit length accepted by browsers
    data_size = 0x7FFFFF00
    riff_size = data_size + 36
    return struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        riff_size,
        b"WAVE",
        b"fmt ",
        16,  # PCM fmt chunk size
        1,  # AudioFormat = PCM
        channels,
        sample_rate,
        byte_rate,
        block_align,
        bits_per_sample,
        b"data",
        data_size,
    )
