import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_to_evm_transfer_115 as target  # noqa: E402


class ImulImmediateFlagTests(unittest.TestCase):
    """IMUL r, r/m, imm defines CF=OF (set iff the signed product
    overflows the operand width). Regression: the handler set
    of=None and left CF stale, so jo/jb after imul-imm read
    undefined/stale flags."""

    def check(self, size, a_unsigned, imm):
        prefix = {16: b"\x66", 32: b"", 64: b"\x48"}[size]
        code = prefix + bytes([0x6b, 0xc0, imm & 0xff])  # imul rAX, rAX, imm8
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = a_unsigned
        m.cf = True  # stale carry must be redefined by imul, not kept
        m.zf = m.sf = m.of = m.pf = False
        m.image = None; m.override = {}; m.seen = set(); m.xmm = [0] * 16
        m.regions = []; m.stubs = {}; m.words = {}; m.steps = 0
        m.writes = set(); m.stops = {}; m.calls = []
        m.cache = {0x1000: target.decode(code, 0x1000)}
        m.step(0x1000)
        mask = (1 << size) - 1
        a = a_unsigned - (1 << size) if a_unsigned >> (size - 1) else a_unsigned
        prod = a * imm
        lo, hi = -(1 << (size - 1)), (1 << (size - 1)) - 1
        expected = not (lo <= prod <= hi)  # CF == OF for imul
        self.assertEqual(m.regs[0] & mask, prod & mask)
        self.assertIs(m.of, expected)
        self.assertIs(m.cf, expected)
        self.assertIs(m.cond(0, 0), expected)       # jo
        self.assertIs(m.cond(1, 0), not expected)   # jno
        self.assertIs(m.cond(2, 0), expected)       # jb (CF)

    def test_imul_imm_cf_of_all_widths(self):
        for size in (16, 32, 64):
            mask = (1 << size) - 1
            smin, smax = 1 << (size - 1), (1 << (size - 1)) - 1
            cases = [(0, 2), (3, 2), (smax, 1), (smax, 2), (smin, 1),
                     (smin, -1), (mask, 2), (mask, -1), (smax, -2),
                     (1 << (size - 2), 2), (1 << (size - 2), -2)]
            for a, imm in cases:
                with self.subTest(size=size, a=hex(a), imm=imm):
                    self.check(size, a, imm)

if __name__ == "__main__":
    unittest.main()
