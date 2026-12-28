#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in action-wire-nonce-admission /
staking-validator-nested-key (#115).

Multiplies occur in the bodies both tools model
(action_wire_nonce_admission_115 body 0x4228080: 4d 69 d2 1f85eb51
imul3 at 0x4228116, 45 69 da 90010000 imul3 at 0x4228124;
staking_validator_nested_key115 body 0x2c58320: 49 69 d7 58010000
imul3 at 0x2c583c2, snapshot lookup 0x36c8430: 48 6b ca 38 imul3 at
0x36c8510).
For MUL and IMUL (one, two and three operand forms) CF/OF report
whether the product fits the operand width, while SF, ZF, AF and PF
are undefined (Intel SDM). Both interpreters set only CF/OF and left
stale SF/ZF/PF in place, so a later je/js/jp/jl/setcc/cmov silently
consumed a fabricated flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_nonce_admission_115 as nonce  # noqa: E402
import staking_validator_nested_key115 as nested  # noqa: E402

MODULES = (nonce, nested)


def machine(mod):
    m = mod.Machine(None)
    # Stale defined values a multiply must not preserve.
    m.sf = m.zf = m.pf = True
    m.af = True
    return m


class MulImulUndefSfZfPf(unittest.TestCase):
    def assert_poisoned(self, m, mod):
        self.assertIsNone(m.sf, mod.__name__)
        self.assertIsNone(m.zf, mod.__name__)
        self.assertIsNone(m.pf, mod.__name__)
        self.assertIsNone(m.af, mod.__name__)

    def test_imul3_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7  # rdx
            # imul rax, rdx, 0x158 (the pinned nested-key immediate shape)
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 0), ("r", 2), 8,
                            target=0x158))
            self.assertEqual(m.regs[0], 7 * 0x158, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assert_poisoned(m, mod)

    def test_imul2_and_imul1_poison_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[0] = 6
            m.regs[1] = 7
            m.step(mod.Insn(0x1000, 4, "imul2", ("r", 0), ("r", 1), 8))
            self.assertEqual(m.regs[0], 42, mod.__name__)
            self.assert_poisoned(m, mod)
            m = machine(mod)
            m.regs[0] = 0x4000000000000000
            m.regs[1] = 4
            m.step(mod.Insn(0x1000, 4, "imul1", ("r", 1), None, 8))
            self.assertIs(m.cf, True, mod.__name__)  # product overflows
            self.assertIs(m.of, True, mod.__name__)
            self.assert_poisoned(m, mod)

    def test_mul_poisons_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[0] = 3
            m.regs[1] = 5
            m.step(mod.Insn(0x1000, 4, "mul", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 15, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assert_poisoned(m, mod)
            m = machine(mod)
            m.regs[0] = 0xFF
            m.regs[1] = 2
            m.step(mod.Insn(0x1000, 3, "mul", ("r", 1), None, 1))
            self.assertEqual(m.regs[0] & 0xFFFF, 0x1FE, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assert_poisoned(m, mod)

    def test_condition_on_undefined_flags_raises_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 0), ("r", 2), 8,
                            target=0x158))
            for code in (4, 5, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0), mod.__name__)   # o: OF only
            self.assertTrue(m.condition(3), mod.__name__)    # ae: CF only
            # A following cmp-style add_sub restores defined flags.
            m.add_sub(1, 1, 0, 8, True)
            self.assertTrue(m.condition(4), mod.__name__)    # e: ZF set
            self.assertFalse(m.condition(8), mod.__name__)   # s: SF clear


if __name__ == "__main__":
    unittest.main()
