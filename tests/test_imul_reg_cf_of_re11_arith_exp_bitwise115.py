import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_arith_exp_bitwise115 as target  # noqa: E402


class ImulRegFlagTests(unittest.TestCase):
    """IMUL r, r/m (0F AF) defines CF=OF (set iff the signed product
    overflows the operand width). Regression: the handler set
    of=cf=None, so jo/jb after imul read undefined flags."""

    def check(self, size, a_unsigned, b_unsigned):
        prefix = {32: b"", 64: b"\x48"}[size]
        code = prefix + bytes([0x0f, 0xaf, 0xc1])  # imul rAX, rCX
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0], m.regs[1] = a_unsigned, b_unsigned
        m.cf = True  # stale carry must be redefined by imul, not kept
        m.zf = m.sf = False
        m.cache = {0x1000: target.decode(code, 0x1000)}
        m.step(0x1000)
        mask = (1 << size) - 1
        def signed(x):
            return x - (1 << size) if x >> (size - 1) else x
        prod = signed(a_unsigned) * signed(b_unsigned)
        lo, hi = -(1 << (size - 1)), (1 << (size - 1)) - 1
        expected = not (lo <= prod <= hi)  # CF == OF for imul
        self.assertEqual(m.regs[0] & mask, prod & mask)
        self.assertIs(m.of, expected)
        self.assertIs(m.cf, expected)
        self.assertIs(m.cond(0, 0), expected)       # jo
        self.assertIs(m.cond(1, 0), not expected)   # jno
        self.assertIs(m.cond(2, 0), expected)       # jb (CF)

    def test_imul_reg_cf_of(self):
        for size in (32, 64):
            mask = (1 << size) - 1
            smin, smax = 1 << (size - 1), (1 << (size - 1)) - 1
            cases = [(0, 5), (3, 2), (smax, 1), (smax, 2), (smin, 1),
                     (smin, mask), (mask, 2), (mask, mask), (smax, mask - 1),
                     (1 << (size - 2), 2), (1 << (size - 2), mask - 1),
                     (smin, 2), (12345, 6789)]
            for a, b in cases:
                with self.subTest(size=size, a=hex(a), b=hex(b)):
                    self.check(size, a, b)

if __name__ == "__main__":
    unittest.main()
