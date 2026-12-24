"""Unit tests for the zero-dependency ISO/IEC 18004 QR code generator."""

import shutil
import subprocess
import tempfile
import unittest

from pppp_cam_bridge.qr import encode_qr_matrix, render_qr_svg, render_qr_terminal


class QrTests(unittest.TestCase):
    def test_version_sizes_and_finder_patterns(self) -> None:
        for payload, expected_size in (
            ("HI", 21),
            ("PTZA-123456-ABCDE", 25),
            ("http://192.168.1.100:4000/stream.mjpg", 29),
            ("https://github.com/zwanski2019/pppp-cam-bridge", 33),
        ):
            mat = encode_qr_matrix(payload)
            self.assertEqual(len(mat), expected_size)
            self.assertTrue(all(len(row) == expected_size for row in mat))
            # Check top-left finder outer border is dark and center 3x3 is dark
            self.assertEqual(mat[0][:7], [1] * 7)
            self.assertEqual(mat[3][2:5], [1, 1, 1])

    def test_svg_and_terminal_render(self) -> None:
        svg = render_qr_svg("PTZA-123456-ABCDE")
        self.assertTrue(svg.startswith("<svg "))
        self.assertTrue(svg.endswith("</svg>"))
        self.assertIn("<rect ", svg)

        art = render_qr_terminal("PTZA-123456-ABCDE")
        self.assertGreater(len(art.splitlines()), 10)

    def test_payload_too_long_raises(self) -> None:
        with self.assertRaises(ValueError):
            encode_qr_matrix("X" * 100)

    def test_invalid_render_dimensions_and_empty_payload(self) -> None:
        self.assertEqual(len(encode_qr_matrix("")), 21)
        with self.assertRaises(ValueError):
            render_qr_svg("OK", module_size=0)
        with self.assertRaises(ValueError):
            render_qr_svg("OK", border=-1)
        with self.assertRaises(ValueError):
            render_qr_terminal("OK", border=-1)

    def test_zbarimg_roundtrip_if_available(self) -> None:
        if not shutil.which("zbarimg"):
            self.skipTest("zbarimg not installed")
        for sample in ("PTZA-123456-ABCDE", "http://192.168.1.100:4000/"):
            mat = encode_qr_matrix(sample)
            n = len(mat)
            scale, border = 5, 4
            dim = (n + 2 * border) * scale
            pixels = bytearray()
            for r in range(dim):
                mr = r // scale - border
                for c in range(dim):
                    mc = c // scale - border
                    dark = 0 <= mr < n and 0 <= mc < n and mat[mr][mc] == 1
                    pixels.append(0 if dark else 255)
            with tempfile.NamedTemporaryFile(suffix=".pgm") as f:
                f.write(f"P5\n{dim} {dim}\n255\n".encode("ascii") + bytes(pixels))
                f.flush()
                decoded = subprocess.check_output(["zbarimg", "--raw", "-q", f.name], text=True).strip()
            self.assertEqual(decoded, sample)


if __name__ == "__main__":
    unittest.main()
