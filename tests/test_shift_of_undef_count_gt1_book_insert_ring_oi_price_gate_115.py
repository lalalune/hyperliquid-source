import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115 as a  # noqa: E402
import oi_price_gate_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked rotate/shift count of 1
    (Intel SDM). For count > 1 it is undefined and must be
    poisoned to None (not a definite False from set_logic, not a
    stale rotate value), and OF-reading conditions (raw codes
    0/1/12/13/14/15, table indexed by code >> 1) must halt
    instead of consuming None through the sf != of comparison.
    Count-1 OF definitions and count-0 flag preservation are
    unchanged."""

    def machine(self, mod):
        m = object.__new__(mod.Machine)
        m.regs = [0] * 16
        m.cf = m.zf = m.sf = m.pf = False
        m.of = True
        return m

    def check(self, mod, op, count_one_of=True):
        m = self.machine(mod); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 2), 8))
        self.assertIsNone(m.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Halt):
                m.condition(code)
        self.assertIn(m.condition(4), (True, False))
        m = self.machine(mod); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 1), 8))
        self.assertIs(m.of, count_one_of)
        self.assertIs(m.condition(0), count_one_of)
        m = self.machine(mod); m.regs[0] = 5
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 0), 8))
        self.assertIs(m.of, True)
        self.assertEqual(m.regs[0], 5)

    def test_first_tool(self):
        # book_insert_ring_115 models no rotate: its decoder SHIFTS
        # table is {4: shl, 5: shr, 6: shl, 7: sar} and step() halts
        # on an unmodelled "rol", so no rotate path can retain a
        # stale OF there. Drive both modelled shift forms instead.
        self.check(a, "shl")
        self.check(a, "shr", count_one_of=False)

    def test_second_tool(self):
        self.check(b, "rol")
        self.check(b, "shl")


if __name__ == "__main__":
    unittest.main()
