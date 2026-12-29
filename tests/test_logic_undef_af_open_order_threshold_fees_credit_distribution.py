#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in open-order-threshold / fees-credit-distribution (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): open_order_threshold_115 bodies 0x5495210..0x5495671
and 0x5495680..0x5495ae1 have 18 and/or/xor/test hits each (85ed
test ebp,ebp at 0x549522d, 4531ed xor r13d,r13d at 0x549538c);
fees_credit_distribution_115 distribution 0x3c1ae50..0x3c1b378 has
19 hits (4885c0 test rax,rax at 0x3c1aed8, 31c9 xor ecx,ecx at
0x3c1aee7), credit 0x3c1a250..0x3c1a3eb has 5 and extra credit
0x3c1a3f0..0x3c1a50b has 3. For AND/OR/XOR/TEST, OF and CF are
cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Both interpreters tracked
cf/zf/sf/of/pf but no AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale as if
defined. add/adc/sub/sbb/cmp, neg and inc/dec define AF;
mul/imul/div/idiv/shifts/tzcnt (AF undefined) poison it too, and
ucomisd clears it.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fees_credit_distribution_115 as fees  # noqa: E402
import open_order_threshold_115 as threshold  # noqa: E402


class LogicUndefAfMixin:
    mod = None

    def make(self):
        return self.mod.Machine(None, [])

    def alu(self, m, op, a, b, cf=False):
        m.regs[0] = a
        m.cf = cf
        ins = types.SimpleNamespace(width=32, ops=[("r", 0, 32), ("i", b)])
        m.alu(op, ins)
        return m

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_logic_poison_af(self):
        m = self.alu(self.make(), "add", 0xF, 1)
        self.assertIs(m.af, True)
        self.alu(m, "xor", 0xFF, 0x0F)
        self.assertIsNone(m.af)
        self.alu(m, "and", 0xFF, 0x0F)
        self.assertIsNone(m.af)
        self.alu(m, "or", 0xF0, 0x0F)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        self.alu(m, "add", 0xE, 1)
        self.assertIs(m.af, False)
        self.alu(m, "sub", 0x10, 1)
        self.assertIs(m.af, True)
        self.alu(m, "cmp", 0x11, 1)
        self.assertIs(m.af, False)

    def test_adc_sbb_carry_in_define_af(self):
        m = self.make()
        self.alu(m, "adc", 0xF, 0, cf=True)
        self.assertIs(m.af, True)
        self.alu(m, "adc", 0xF, 0, cf=False)
        self.assertIs(m.af, False)
        self.alu(m, "sbb", 0x10, 0, cf=True)
        self.assertIs(m.af, True)
        self.alu(m, "sbb", 0x10, 0, cf=False)
        self.assertIs(m.af, False)


class OpenOrderThresholdLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = threshold


class FeesCreditDistributionLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = fees


if __name__ == "__main__":
    unittest.main()
