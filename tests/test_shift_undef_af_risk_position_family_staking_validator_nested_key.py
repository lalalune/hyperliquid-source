"""AF must be tri-state: defined by add/sub, undefined (None) after shifts/logic/mul."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import risk_position_family115 as risk  # noqa: E402
import staking_validator_nested_key115 as staking  # noqa: E402


class ShiftUndefAfTest(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIsNone(m.af)  # uninitialised AF is undefined, not False
        # add_sub defines AF from bit 3, including carry-in (adc/sbb).
        m.add_sub(0x0F, 0x01, 0, 8, False)
        self.assertIs(m.af, True)
        m.add_sub(0x0E, 0x01, 1, 8, False)
        self.assertIs(m.af, True)  # 0xE + 0x1 + carry crosses bit 3
        m.add_sub(0x10, 0x01, 0, 8, True)
        self.assertIs(m.af, True)  # borrow out of bit 3
        m.add_sub(0x11, 0x01, 0, 8, True)
        self.assertIs(m.af, False)
        # Logic and nonzero-count shifts poison AF via set_logic.
        m.af = True
        m.set_logic(0x2A, 8)
        self.assertIsNone(m.af)
        for op in ("shl", "shr", "sar"):
            m.af = True
            m.regs[0] = 0x40
            m.step(mod.Insn(0x1000, 3, op, ("r", 0), ("i", 1), width=8))
            self.assertIsNone(m.af, op)
            # A masked count of 0 leaves flags (and AF) unchanged.
            m.af = True
            m.step(mod.Insn(0x1000, 3, op, ("r", 0), ("i", 0), width=8))
            self.assertIs(m.af, True, op + " count 0")
        # ROL/ROR and SHLD poison AF on a nonzero count only.
        for op in ("rol", "ror"):
            m.af = True
            m.regs[0] = 0x81
            m.step(mod.Insn(0x1000, 3, op, ("r", 0), ("i", 1), width=8))
            self.assertIsNone(m.af, op)
        m.af = True
        m.regs[0], m.regs[3] = 0x1234, 0x5678
        m.step(mod.Insn(0x1000, 4, "shld", ("r", 0), ("r", 3), width=8, target=4))
        self.assertIsNone(m.af, "shld")
        # Mul/div poison AF.
        m.af = True
        m.regs[0] = 3
        m.step(mod.Insn(0x1000, 3, "mul", ("r", 3), None, width=8))
        self.assertIsNone(m.af, "mul")
        # NEG defines AF through the subtraction; it is not poisoned.
        m.af = None
        m.regs[0] = 0x11
        m.step(mod.Insn(0x1000, 3, "neg", ("r", 0), None, width=8))
        self.assertIs(m.af, True, "neg")

    def test_risk_position_family(self):
        self.check(risk)

    def test_staking_validator_nested_key(self):
        self.check(staking)


if __name__ == "__main__":
    unittest.main()
