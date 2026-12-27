import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import abci_state_save_generic_115 as generic  # noqa: E402
import abci_state_save_timed_115 as timed  # noqa: E402

TOOLS = (generic, timed)
IMAGES = {tool.__name__: tool.load_image() for tool in TOOLS}


class PackedByteEqArm(unittest.TestCase):
    """The >=16-byte arm of 0x159FCA0 (paddb/pminub/pcmpeqb/pand/por/pmovmskb)."""

    def run_eq(self, a, b):
        return [tool.run_eq(IMAGES[tool.__name__], a, b) for tool in TOOLS]

    def test_sixteen_bytes_equal_ignoring_case(self):
        for got in self.run_eq(b"AbCdEfGhIjKlMnOp", b"aBcDeFgHiJkLmNoP"):
            self.assertEqual(got, ("ret", 1))

    def test_sixteen_bytes_unequal(self):
        for got in self.run_eq(b"AbCdEfGhIjKlMnOp", b"aBcDeFgHiJkLmNoQ"):
            self.assertEqual(got, ("ret", 0))

    def test_tail_after_full_block(self):
        # 17..31 bytes take one SIMD block plus the overlapping tail block.
        for a, b, want in ((b"ABCDEFGHIJKLMNOPQ", b"abcdefghijklmnopq", 1),
                           (b"ABCDEFGHIJKLMNOPQ", b"abcdefghijklmnopx", 0),
                           (b"Z" * 31, b"z" * 31, 1),
                           (b"Z" * 30 + b"A", b"z" * 30 + b"b", 0)):
            for got in self.run_eq(a, b):
                self.assertEqual(got, ("ret", want), (a, b))

    def test_two_full_blocks(self):
        a = b"0123456789ABCDEFGHIJKLMNOPQRSTUV"
        for got in self.run_eq(a, a.lower()):
            self.assertEqual(got, ("ret", 1))
        for got in self.run_eq(a, a.lower()[:-1] + b"w"):
            self.assertEqual(got, ("ret", 0))

    def test_non_alpha_bytes_are_exact(self):
        # Bytes outside A-Z/a-z must match exactly, even at SIMD length:
        # '[' (0x5B) and '{' (0x7B) differ by 0x20 but are not letters.
        a = b"ABCDEFGHIJKLMNO["
        for got in self.run_eq(a, b"abcdefghijklmno{"):
            self.assertEqual(got, ("ret", 0))
        for got in self.run_eq(a, b"abcdefghijklmno["):
            self.assertEqual(got, ("ret", 1))


if __name__ == "__main__":
    unittest.main()
