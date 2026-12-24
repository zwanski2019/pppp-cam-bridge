"""Zero-dependency ISO/IEC 18004 QR Code generator (Byte mode, ECC Level M, Versions 1–4).

Generates crisp SVG markup (for the web UI) and Unicode half-block terminal art
(for CLI mobile pairing & LAN access links) without requiring any third-party
libraries. Supports UTF-8 payloads up to 62 bytes.
"""

from __future__ import annotations

# (version, size, total_data_cw, ec_per_block, num_blocks, alignment_centers)
_VERSION_SPECS: tuple[tuple[int, int, int, int, int, tuple[int, ...]], ...] = (
    (1, 21, 16, 10, 1, ()),
    (2, 25, 28, 16, 1, (6, 18)),
    (3, 29, 44, 26, 1, (6, 22)),
    (4, 33, 64, 18, 2, (6, 26)),
)

# GF(256) with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for i in range(ec_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _format_bits_m(mask: int) -> int:
    """Compute 15-bit BCH(15,5) format word for ECC level M (00) + mask (0..7)."""
    data = (0b00 << 3) | (mask & 0x7)
    rem = data << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return ((data << 10) | rem) ^ 0x5412


def _mask_condition(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(mat: list[list[int]]) -> int:
    n = len(mat)
    score = 0
    # Rule 1: 5+ adjacent same-color modules in row/col
    for r in range(n):
        run = 1
        for c in range(1, n):
            if mat[r][c] == mat[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run = 1
        if run >= 5:
            score += run - 2
    for c in range(n):
        run = 1
        for r in range(1, n):
            if mat[r][c] == mat[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run = 1
        if run >= 5:
            score += run - 2
    # Rule 2: 2x2 blocks
    for r in range(n - 1):
        for c in range(n - 1):
            v = mat[r][c]
            if v == mat[r][c + 1] == mat[r + 1][c] == mat[r + 1][c + 1]:
                score += 3
    # Rule 3: finder-like patterns
    p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for r in range(n):
        row = mat[r]
        for c in range(n - 10):
            seg = row[c : c + 11]
            if seg == p1 or seg == p2:
                score += 40
    for c in range(n):
        col = [mat[r][c] for r in range(n)]
        for r in range(n - 10):
            seg = col[r : r + 11]
            if seg == p1 or seg == p2:
                score += 40
    # Rule 4: dark ratio balance
    dark = sum(sum(row) for row in mat)
    pct = (dark * 100) // (n * n)
    score += (abs(pct - 50) // 5) * 10
    return score


def encode_qr_matrix(text: str) -> list[list[int]]:
    """Encode ``text`` into a square matrix of 0 (light) and 1 (dark) QR modules."""
    raw = text.encode("utf-8")
    spec = None
    for s in _VERSION_SPECS:
        # Byte mode overhead: 4-bit mode + 8-bit count = 12 bits -> max bytes = data_cw - 2
        if len(raw) <= s[2] - 2:
            spec = s
            break
    if spec is None:
        raise ValueError(f"QR payload too long ({len(raw)} bytes; max 62 bytes)")

    ver, size, data_cw, ec_per_blk, num_blocks, align_centers = spec

    # Build bit buffer: 0100 (Byte mode) + 8-bit length + payload + terminator + pad bytes
    bits: list[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)
    push_bits(len(raw), 8)
    for b in raw:
        push_bits(b, 8)

    cap_bits = data_cw * 8
    term = min(4, cap_bits - len(bits))
    push_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [0] * (len(bits) // 8)
    for i in range(len(codewords)):
        byte = 0
        for b in bits[i * 8 : i * 8 + 8]:
            byte = (byte << 1) | b
        codewords[i] = byte

    pad_cycle = (0xEC, 0x11)
    p_idx = 0
    while len(codewords) < data_cw:
        codewords.append(pad_cycle[p_idx & 1])
        p_idx += 1

    # Split into RS blocks & interleave
    blk_data_len = data_cw // num_blocks
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    for b_idx in range(num_blocks):
        blk = codewords[b_idx * blk_data_len : (b_idx + 1) * blk_data_len]
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_per_blk))

    final_bytes: list[int] = []
    for i in range(blk_data_len):
        for blk in data_blocks:
            final_bytes.append(blk[i])
    for i in range(ec_per_blk):
        for ec in ec_blocks:
            final_bytes.append(ec[i])

    final_bits: list[int] = []
    for b in final_bytes:
        for shift in range(7, -1, -1):
            final_bits.append((b >> shift) & 1)

    # Prepare base matrix + function mask
    base = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            base[r][c] = val
            is_func[r][c] = True

    def place_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    set_func(r, c, 1 if dark else 0)
                else:
                    set_func(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        set_func(6, i, bit)
        set_func(i, 6, bit)

    # Alignment patterns
    for ar in align_centers:
        for ac in align_centers:
            if (ar == 6 and ac == 6) or (ar == 6 and ac == size - 7) or (ar == size - 7 and ac == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(ar + dr, ac + dc, 1 if dark else 0)

    # Reserve format information strips + dark module
    for i in range(9):
        if i != 6:
            set_func(8, i, 0)
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
        set_func(size - 1 - i, 8, 0)
    set_func(size - 8, 8, 1)  # fixed dark module

    # Place data bits in upward/downward 2-column zigzag
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not is_func[r][c]:
                    val = final_bits[bit_idx] if bit_idx < len(final_bits) else 0
                    base[r][c] = val
                    bit_idx += 1
        upward = not upward
        col -= 2

    def apply_format(mat: list[list[int]], mask: int) -> None:
        fmt = _format_bits_m(mask)
        # Bit 14 (MSB) to bit 0 (LSB)
        bits15 = [(fmt >> i) & 1 for i in range(14, -1, -1)]
        # Top-left horizontal & vertical
        tl_h = [0, 1, 2, 3, 4, 5, 7, 8]
        for idx, c in enumerate(tl_h):
            mat[8][c] = bits15[idx]
        tl_v = [7, 5, 4, 3, 2, 1, 0]
        for idx, r in enumerate(tl_v):
            mat[r][8] = bits15[8 + idx]
        # Bottom-left vertical (bits 14..8 -> idx 0..6) & top-right horizontal (bits 7..0 -> idx 7..14)
        for i in range(7):
            mat[size - 1 - i][8] = bits15[i]
        for i in range(8):
            mat[8][size - 8 + i] = bits15[7 + i]

    # Pick lowest-penalty mask 0..7
    best_mat: list[list[int]] | None = None
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in base]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_condition(mask, r, c):
                    cand[r][c] ^= 1
        apply_format(cand, mask)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand

    assert best_mat is not None
    return best_mat


def render_qr_svg(text: str, module_size: int = 8, border: int = 4) -> str:
    """Render ``text`` as a crisp, self-contained SVG QR code."""
    if module_size < 1:
        raise ValueError(f"module_size must be >= 1, got {module_size}")
    if border < 0:
        raise ValueError(f"border must be >= 0, got {border}")
    mat = encode_qr_matrix(text)
    n = len(mat)
    dim = (n + 2 * border) * module_size
    rects: list[str] = []
    for r, row in enumerate(mat):
        y = (r + border) * module_size
        for c, val in enumerate(row):
            if val:
                x = (c + border) * module_size
                rects.append(f'<rect x="{x}" y="{y}" width="{module_size}" height="{module_size}"/>')
    body = "".join(rects)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<g fill="#000000">{body}</g>'
        f"</svg>"
    )


def render_qr_terminal(text: str, border: int = 2) -> str:
    """Render ``text`` as compact Unicode half-block terminal art."""
    if border < 0:
        raise ValueError(f"border must be >= 0, got {border}")
    mat = encode_qr_matrix(text)
    n = len(mat)
    padded: list[list[int]] = [[0] * (n + 2 * border) for _ in range(border)]
    for row in mat:
        padded.append([0] * border + row + [0] * border)
    padded.extend([[0] * (n + 2 * border) for _ in range(border)])
    if len(padded) % 2 == 1:
        padded.append([0] * (n + 2 * border))

    # Invert for dark terminals (white quiet zone = bright blocks, dark module = space)
    lines: list[str] = []
    for r in range(0, len(padded), 2):
        top = padded[r]
        bot = padded[r + 1]
        chars = []
        for t, b in zip(top, bot):
            if t == 0 and b == 0:
                chars.append("█")
            elif t == 0 and b == 1:
                chars.append("▀")
            elif t == 1 and b == 0:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)
