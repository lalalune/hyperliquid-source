#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in re007 oracle-dispatch / fees-credit-caller tools (#115).

Multiplies occur in the bodies both tools model (re007 ROOT_FN
0x2753b90: 48 f7 e1 mul at 0x2753bbd and 4d 69 ec 10050000 imul3 at
0x2753bd7; BODY_FN 0x2d35a80: 48 6b f9 38 imul3 at 0x2d35bc7 and
48 f7 e1 mul at 0x2d35d80; fees FN 0x3c10000: 49 f7 e2 mul at
0x3c100e4 and 48 f7 e1 mul at 0x3c102e5; CALL 0x434f660: 48 69 d6
58010000 imul3 at 0x434f67d and 49 f7 e0 mul at 0x434f698).
For MUL/IMUL only CF/OF are defined; SF/ZF/PF are undefined (Intel
SDM). Both standalone Machine evaluators set CF/OF on mul/imul1/
imul2/imul3 and left SF/ZF/PF stale, so a later je/js/jle/setcc
silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fees_credit_caller_115 as fees  # noqa: E402
import re007_oracle_dispatch_115 as re007  # noqa: E402

MODULES = (re007, fees)


def machine(mod):
    m = mod.Machine(None)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    return m


def insn(mod, op, a=None, b=None, width=8, target=None):
    return mod.Insn(0x1000, 4, op, a, b, width=width, target=target)


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            self.assertEqual(m.step(insn(mod, "imul3", ("r", 1), ("r", 1), target=10)), 0x1004)
            self.assertEqual(m.regs[1], 70)
            self.assertIs(m.cf, False)
            self.assertIs(m.of, False)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_mul_poisons_sf_zf_pf(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[mod.RAX] = 6
            m.regs[2] = 7
            m.step(insn(mod, "mul", ("r", 2)))
            self.assertEqual(m.regs[mod.RAX], 42)
            self.assertIs(m.cf, False)
            self.assertIs(m.of, False)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_imul2_overflow_cf_of_kept_flags_poisoned(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 1 << 62
            m.regs[2] = 4
            m.step(insn(mod, "imul2", ("r", 1), ("r", 2)))
            self.assertIs(m.cf, True)
            self.assertIs(m.of, True)
            self.assertIsNone(m.sf)
            self.assertIsNone(m.zf)
            self.assertIsNone(m.pf)

    def test_condition_on_undefined_flags_raises(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            m.step(insn(mod, "imul3", ("r", 1), ("r", 1), target=10))
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0))   # jo: OF only
            self.assertTrue(m.condition(1))    # jno
            self.assertFalse(m.condition(2))   # jb: CF only
            self.assertTrue(m.condition(3))    # jae

    def test_cmp_restores_defined_flags(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[1] = 7
            m.step(insn(mod, "imul3", ("r", 1), ("r", 1), target=10))
            m.step(insn(mod, "cmp", ("r", 1), ("r", 1)))
            self.assertIs(m.zf, True)
            self.assertIs(m.sf, False)
            self.assertIsNotNone(m.pf)
            self.assertTrue(m.condition(4))    # je readable again


if __name__ == "__main__":
    unittest.main()
