#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in staking-validator-snapshot / vault-base-conversion (#115).

Multiplies occur in the bodies both tools model
(staking_validator_snapshot115 body 0x36c8430: 48 6b ca 38 imul rcx,rdx,0x38
at 0x36c8510, 48 6b c2 68 imul rax,rdx,0x68 at 0x36c85b9; ring search
0x4551810: 4c 6b d6 38 imul r10,rsi,0x38 at 0x455187c;
vault_base_conversion115 body 0x3beb980: 48 f7 e1 mul rcx at 0x3bebb60,
48 69 c2 10 27 00 00 imul rax,rdx,10000 at 0x3bebb67; per-entry body
0x448b800: 4c 0f af 76 10 imul r14,[rsi+0x10] at 0x448b81c).
For MUL/IMUL only CF/OF are defined; SF/ZF/PF (and AF) are undefined
(Intel SDM). The staking interpreter poisoned PF only and the vault
interpreter poisoned nothing, so SF/ZF (and PF in vault) kept stale
values from before the multiply and a later je/js/jl/setcc/cmov
silently consumed an invented flag value as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115 as staking  # noqa: E402
import vault_base_conversion115 as vault  # noqa: E402

MODULES = (staking, vault)


def machine(mod):
    m = mod.Machine(None)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    return m


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x38))
            self.assertEqual(m.regs[1], 7 * 0x38, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_mul_and_imul2_poison_sf_zf_pf_both(self):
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

    def test_condition_on_undefined_flags_raises_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x38))
            # e/ne/be/a (ZF), s/ns (SF), p/np (PF), l/ge/le/g (SF/ZF)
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
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x38))
            m.regs[1] = 5
            m.step(mod.Insn(0x1004, 3, "cmp", ("r", 1), ("r", 1), 8))
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)   # e
            self.assertFalse(m.condition(8), mod.__name__)  # s


if __name__ == "__main__":
    unittest.main()
