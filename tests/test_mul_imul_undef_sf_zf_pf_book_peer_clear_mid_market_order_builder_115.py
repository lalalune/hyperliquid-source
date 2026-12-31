#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in book-peer-clear / mid-market-order-builder (#115).

Multiplies occur in the bodies both tools model
(book_peer_clear_115 body 0x58e6960: 48 69 c9 10010000 imul3 at
0x58e69d3, 48 6b ca 70 imul3 at 0x58e6b40, body 0x58e2a80:
49 f7 a6 10010000 mul at 0x58e2b75; mid_market_order_builder_115
body 0x58f4c70: 48 f7 e1 mul at 0x58f4ca6, 4c 69 e2 10050000 imul3
at 0x58f4cca, 4d 69 c9 1f85eb51 imul3 at 0x58f4eaa).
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
import book_peer_clear_115 as clear  # noqa: E402
import mid_market_order_builder_115 as mid  # noqa: E402

MODULES = (clear, mid)


def machine(mod):
    m = mod.Machine(None)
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
            m.regs[1] = 7  # rcx
            # imul rcx, rcx, 0x110 (the pinned book-peer-clear shape)
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 1), ("r", 1), 8,
                            target=0x110))
            self.assertEqual(m.regs[1], 7 * 0x110, mod.__name__)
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
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            self.assert_poisoned(m, mod)

    def test_mul_poisons_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[0] = 3
            m.regs[1] = 5
            m.step(mod.Insn(0x1000, 3, "mul", ("r", 1), None, 8))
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
            m.regs[1] = 7
            m.step(mod.Insn(0x1000, 7, "imul3", ("r", 1), ("r", 1), 8,
                            target=0x110))
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0), mod.__name__)   # o: OF only
            self.assertTrue(m.condition(3), mod.__name__)    # ae: CF only
            m.add_sub(1, 1, 0, 8, True)
            self.assertTrue(m.condition(4), mod.__name__)    # e: ZF set
            self.assertFalse(m.condition(8), mod.__name__)   # s: SF clear


if __name__ == "__main__":
    unittest.main()
