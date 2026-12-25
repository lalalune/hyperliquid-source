import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def machine():
    m = mod.Machine([], None, {})
    m.pc = 0
    return m


class BsrZeroTests(unittest.TestCase):
    def test_bsr_zero_sets_zf_and_keeps_destination(self):
        m = machine()
        m.setreg(mod.RAX, 0x1122334455667788)
        m.setreg(mod.RCX, 0)
        m.i_bsr((("r", mod.RAX, 8), ("r", mod.RCX, 8)))
        self.assertTrue(m.zf)
        self.assertEqual(m.regs[mod.RAX], 0x1122334455667788)

    def test_bsr_zero_32bit(self):
        m = machine()
        m.setreg(mod.RAX, 0xAABBCCDD)
        m.setreg(mod.RCX, 0x100000000)
        m.i_bsr((("r", mod.RAX, 4), ("r", mod.RCX, 4)))
        self.assertTrue(m.zf)
        self.assertEqual(m.regs[mod.RAX], 0xAABBCCDD)

    def test_bsr_nonzero_unchanged(self):
        m = machine()
        m.setreg(mod.RAX, 0)
        m.setreg(mod.RCX, 0x10)
        m.i_bsr((("r", mod.RAX, 8), ("r", mod.RCX, 8)))
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[mod.RAX], 4)


if __name__ == "__main__":
    unittest.main()
