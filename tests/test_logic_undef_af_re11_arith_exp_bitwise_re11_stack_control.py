#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11-arith-exp-bitwise / re11-stack-control (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re11_arith_exp_bitwise115 EXP body
0x298f6a0..0x298f7ed has 83f00f (xor eax,0xf) at 0x298f6e9 and
4885d2 (test rdx,rdx) at 0x298f718 (12 hits; SIGNEXTEND
0x298f430..0x298f5a3 has 16 hits); re11_stack_control115 DUP1 body
0x2995bf0..0x2995c2a has 31c0 (xor eax,eax) at 0x2995c24 and DUPN
0x2995e10..0x2995e82 has 31c0 at 0x2995e7c. For AND/OR/XOR/TEST, OF
and CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Both interpreters tracked
cf/zf/sf/of/pf but no AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale as if
defined. adc/sbb with an unknown carry-in must likewise poison AF
instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_arith_exp_bitwise115 as arith  # noqa: E402
import re11_stack_control115 as stack  # noqa: E402


class LogicUndefAfMixin:
    mod = None

    def make(self):
        return self.mod.Machine(None)

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_logic_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.flags_logic(0xFF, 32)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        m.flags_add(0xE, 1, 32)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 32)
        self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 32)
        self.assertIs(m.af, False)

    def test_adc_sbb_unknown_carry_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.cf = None
        m.flags_adc(0xE, 0, 32)
        self.assertIsNone(m.af)
        m.cf = None
        m.flags_sbb(0x10, 0, 32)
        self.assertIsNone(m.af)
        m.cf = True
        m.flags_adc(0xF, 0, 32)
        self.assertIs(m.af, True)


class Re11ArithExpBitwiseLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = arith


class Re11StackControlLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = stack


if __name__ == "__main__":
    unittest.main()
