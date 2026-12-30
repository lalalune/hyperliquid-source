import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re004_action_dispatch_115 as dispatch  # noqa: E402
import re007_oracle_dispatch_115 as oracle  # noqa: E402


class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIsNone(m.af)  # undefined at construction, not False
        # add defines AF from bit-3 carry: 0x0F + 1 carries out of bit 3.
        m.add_sub(0x0F, 1, 0, 8, False)
        self.assertIs(m.af, True)
        m.add_sub(0x01, 1, 0, 8, False)
        self.assertIs(m.af, False)
        # sub/adc/sbb include carry-in in the bit-3 borrow/carry.
        m.add_sub(0x10, 0x0F, 1, 8, True)
        self.assertIs(m.af, True)  # 0x0 < 0xF + 1
        m.add_sub(0x0E, 1, 1, 8, False)
        self.assertIs(m.af, True)  # 0xE + 1 + carry-in 1 > 0xF
        # Nonzero-count shl/shr/sar poison AF via set_logic; zero count keeps it.
        for op in ("shl", "shr", "sar"):
            m.af = True
            m.regs[0] = 0x40
            m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 1), 8))
            self.assertIsNone(m.af, op)
            m.af = True
            m.regs[0] = 0x40
            m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 0), 8))
            self.assertIs(m.af, True, op + " count 0")
        # Logic/test poison AF.
        m.af = True
        m.regs[0] = 0xFF
        m.step(mod.Insn(0, 1, "test", ("r", 0), ("i", 0x0F), 8))
        self.assertIsNone(m.af)
        # Rol/ror nonzero poison; zero count keeps.
        for op in ("rol", "ror"):
            m.af = False
            m.regs[0] = 0x40
            m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 1), 8))
            self.assertIsNone(m.af, op)
            m.af = False
            m.regs[0] = 0x40
            m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 0), 8))
            self.assertIs(m.af, False, op + " count 0")
        # Mul poisons AF.
        m.af = True
        m.regs[0] = 3
        m.step(mod.Insn(0, 1, "mul", ("i", 2), None, 8))
        self.assertIsNone(m.af)
        # Inc redefines AF and preserves CF; neg defines AF (not poisoned).
        m.af = None
        m.cf = True
        m.regs[0] = 0x0F
        m.step(mod.Insn(0, 1, "inc", ("r", 0), None, 8))
        self.assertIs(m.af, True)
        self.assertIs(m.cf, True)
        m.af = None
        m.regs[0] = 1
        m.step(mod.Insn(0, 1, "neg", ("r", 0), None, 8))
        self.assertIs(m.af, True)  # 0 - 1 borrows into bit 4

    def test_re004_action_dispatch(self):
        self.check(dispatch)

    def test_re007_oracle_dispatch(self):
        self.check(oracle)


if __name__ == "__main__":
    unittest.main()
