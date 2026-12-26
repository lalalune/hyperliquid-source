"""Regression: SHLD/SHRD count is masked to 5 bits even at 64-bit width.

Intel SDM SHLD/SHRD: the count is masked to 5 bits (0..31) regardless of
operand size, unlike SHL/SHR which mask to 6 bits in 64-bit mode.  A count
of 32 is therefore a no-op that preserves the destination and the flags,
and a count of 33 shifts by 1.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_amount_scale as t  # noqa: E402

OLD = 0x1122334455667788


def run_op(name, count):
    m = t.Machine([], None, {})
    m.pc = 0x1000
    m.setreg(t.RAX, OLD)
    m.setreg(t.RCX, count)
    m.setreg(t.RDX, 0x8000000000000000)
    m.cf, m.zf, m.sf, m.of, m.pf = True, True, True, True, True
    getattr(m, name)([("r", t.RAX, 8), ("r", t.RDX, 8), ("r", t.RCX, 1)])
    return m


class ShldShrdCountMask(unittest.TestCase):
    def test_shld_count32_is_noop(self):
        m = run_op("i_shld", 32)
        self.assertEqual(m.regs[t.RAX], OLD)
        self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_shrd_count33_shifts_by_one(self):
        m = run_op("i_shrd", 33)
        self.assertEqual(m.regs[t.RAX], OLD >> 1)
        self.assertFalse(m.cf)  # last bit out is old rax bit 0
        self.assertFalse(m.sf)
        self.assertFalse(m.zf)

    def test_shrd_count32_is_noop(self):
        m = run_op("i_shrd", 32)
        self.assertEqual(m.regs[t.RAX], OLD)
        self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)


if __name__ == "__main__":
    unittest.main()
