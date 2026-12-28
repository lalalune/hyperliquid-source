#!/usr/bin/env python3
"""DIV/IDIV undefined flags in funding-premium / mid-market-order-builder (#115).

Divides occur in the bodies both tools model (funding-premium FN
0x46a6370: 48 f7 f7 div at 0x46a673f, f7 f7 div at 0x46a674b,
48 f7 f1 div at 0x46a679f; mid-market-order-builder FN 0x23e3b40:
48 f7 f1 div at 0x23e3d03, f7 f1 div at 0x23e3d0c; FN 0x58f4c70:
48 f7 f1 div at 0x58f4e33). For DIV/IDIV, CF/OF/SF/ZF/AF/PF are all
undefined (Intel SDM). Both standalone Machine evaluators left every
flag stale after div/idiv, so a later jcc/setcc/cmovcc/adc/rcl silently
consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115 as funding  # noqa: E402
import mid_market_order_builder_115 as mid  # noqa: E402

MODULES = (funding, mid)


def machine(mod):
    m = mod.Machine(None)
    m.cf = m.of = m.sf = m.zf = m.pf = True  # stale values div must not preserve
    return m


def insn(mod, op, a=None, b=None, width=8, cc=None):
    return mod.Insn(0x1000, 4, op, a, b, width=width, cc=cc)


def divided(mod):
    m = machine(mod)
    m.regs[mod.RAX] = 100
    m.regs[mod.RDX] = 0
    m.regs[1] = 7
    m.step(insn(mod, "div", ("r", 1)))
    return m


class DivIdivUndefFlags(unittest.TestCase):
    def test_div_poisons_all_flags(self):
        for mod in MODULES:
            m = divided(mod)
            self.assertEqual(m.regs[mod.RAX], 14)
            self.assertEqual(m.regs[mod.RDX], 2)
            for flag in ("cf", "of", "sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_idiv_poisons_all_flags(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[mod.RAX] = (-100) & ((1 << 64) - 1)
            m.regs[mod.RDX] = (1 << 64) - 1
            m.regs[1] = 7
            m.step(insn(mod, "idiv", ("r", 1)))
            self.assertEqual(m.regs[mod.RAX], (-14) & ((1 << 64) - 1))
            for flag in ("cf", "of", "sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_on_undefined_flags_raises(self):
        for mod in MODULES:
            m = divided(mod)
            for code in range(16):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)

    def test_adc_and_rcl_on_undefined_cf_raise(self):
        for mod in MODULES:
            m = divided(mod)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(insn(mod, "adc", ("r", 3), ("r", 1)))
            m = divided(mod)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(insn(mod, "rcl", ("r", 3), ("i", 1)))

    def test_cmp_restores_defined_flags(self):
        for mod in MODULES:
            m = divided(mod)
            m.step(insn(mod, "cmp", ("r", 1), ("r", 1)))
            self.assertIs(m.zf, True)
            self.assertIs(m.cf, False)
            self.assertIs(m.sf, False)
            self.assertIsNotNone(m.pf)
            self.assertTrue(m.condition(4))  # je readable again


if __name__ == "__main__":
    unittest.main()
