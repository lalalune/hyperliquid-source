#!/usr/bin/env python3
"""MUL/IMUL/DIV undefined SF/ZF/PF in risk-position-update / staking-admission-gate (#115).

Multiplies/divides occur in the bodies both tools model
(risk_position_update115 body 0x448bc30: 4d 0f af d3 imul2 at
0x448bcf6, 4c 0f af fb at 0x448bd07, 49 f7 f2 div at 0x448c095;
staking_admission_gate115 gate body 0x2bdb230: 48 69 e8 10 05 00 00
imul3 at 0x2bdb32e). For MUL/IMUL only CF/OF are defined; SF/ZF/PF
are undefined (Intel SDM), and DIV defines no flags at all. Neither
interpreter poisoned SF/ZF/PF, so they kept stale values from before
the multiply/divide and a later je/js/jl/setcc/cmov silently consumed
an invented flag value as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import risk_position_update115 as risk  # noqa: E402
import staking_admission_gate115 as gate  # noqa: E402

MODULES = (risk, gate)


def machine(mod):
    m = mod.Machine(None)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    return m


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x510))
            self.assertEqual(m.regs[1], 7 * 0x510, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_mul_imul2_and_div_poison_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[0] = 10000
            m.regs[1] = 3
            m.step(mod.Insn(0x1000, 3, "mul", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 30000, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            m = machine(mod)
            m.regs[1] = 5
            m.regs[2] = -2 & 0xFFFFFFFFFFFFFFFF
            m.step(mod.Insn(0x1000, 4, "imul2", ("r", 1), ("r", 2), 8))
            self.assertEqual(m.regs[1], -10 & 0xFFFFFFFFFFFFFFFF,
                             mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            m = machine(mod)
            m.regs[0] = 100
            m.regs[2] = 0
            m.regs[1] = 7
            m.step(mod.Insn(0x1000, 3, "div", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 14, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_condition_on_undefined_flags_raises_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x510))
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0), mod.__name__)  # o: OF only
            self.assertTrue(m.condition(1), mod.__name__)   # no
            self.assertFalse(m.condition(2), mod.__name__)  # b: CF only
            self.assertTrue(m.condition(3), mod.__name__)   # ae

    def test_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x510))
            m.regs[1] = 5
            m.step(mod.Insn(0x1007, 3, "cmp", ("r", 1), ("r", 1), 8))
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)   # e
            self.assertFalse(m.condition(8), mod.__name__)  # s


if __name__ == "__main__":
    unittest.main()
