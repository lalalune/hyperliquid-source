#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re21-caller-deduct / re11-warm-table (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re21_caller_deduct115 payer helper 0x2973440..0x29738de
has 4885c0 (test rax,rax) at 0x29735ce and 31d2 (xor edx,edx) at
0x297374c (13 hits; driver A 0x29a1290..0x29a5fca 176 hits);
re11_warm_table115 map reserve 0x3eda870..0x3edae06 has 4883e0f8
(and rax,-8) at 0x3eda8a3 and 4531d2 (xor r10d,r10d) at 0x3eda917
(50 hits; set 0x143d5f0 48 hits, drop 0x2a03a10 8 hits).
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
evaluators tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_warm_table115 as warm  # noqa: E402
import re21_caller_deduct115 as caller  # noqa: E402


class LogicUndefAf:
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
        m.cf = True
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)


class CallerDeductLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = caller


class WarmTableLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = warm


if __name__ == "__main__":
    unittest.main()
