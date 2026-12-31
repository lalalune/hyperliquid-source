import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115 as a  # noqa: E402
import evm_keccak_ripemd_115 as b  # noqa: E402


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

    def check(self, mod, op):
        m = self.machine(mod); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 2), 8))
        self.assertIsNone(m.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Halt):
                m.condition(code)
        self.assertIn(m.condition(4), (True, False))
        m = self.machine(mod); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 1), 8))
        self.assertIs(m.of, True)
        self.assertIs(m.condition(0), True)
        m = self.machine(mod); m.regs[0] = 5
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 0), 8))
        self.assertIs(m.of, True)
        self.assertEqual(m.regs[0], 5)

        # Masking precedes the multi-bit decision: 65 & 63 == 1
        # defines OF (no poison, jo does not halt), 64 & 63 == 0
        # leaves flags and register untouched.
        m = self.machine(mod); m.regs[0] = 1 << 62; m.of = None
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 65), 8))
        self.assertIs(m.of, True)
        self.assertIs(m.condition(0), True)
        m = self.machine(mod); m.regs[0] = 5
        m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("i", 64), 8))
        self.assertIs(m.of, True)
        self.assertEqual(m.regs[0], 5)

    def check_shr(self, mod):
        # The shr/logic sub-branch: count > 1 poisons OF (not the
        # definite False set_logic wrote) and OF conditions halt;
        # count 1 defines OF as the original MSB (False here, even
        # from a poisoned preset); count 0 / masked 64 leave flags
        # and register untouched; masked 65 == 1 defines OF.
        m = self.machine(mod); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 4, "shr", ("r", 0), ("i", 2), 8))
        self.assertIsNone(m.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Halt):
                m.condition(code)
        for count in (1, 65):
            m = self.machine(mod); m.regs[0] = 1 << 62; m.of = None
            m.step(mod.Insn(0x1000, 4, "shr", ("r", 0), ("i", count), 8))
            self.assertIs(m.of, False)
            self.assertIs(m.condition(0), False)
        for count in (0, 64):
            m = self.machine(mod); m.regs[0] = 5
            m.step(mod.Insn(0x1000, 4, "shr", ("r", 0), ("i", count), 8))
            self.assertIs(m.of, True)
            self.assertEqual(m.regs[0], 5)

    def test_first_tool(self):
        self.check(a, "rol"); self.check(a, "shl"); self.check_shr(a)

    def test_second_tool(self):
        self.check(b, "rol"); self.check(b, "shl"); self.check_shr(b)


if __name__ == "__main__":
    unittest.main()
