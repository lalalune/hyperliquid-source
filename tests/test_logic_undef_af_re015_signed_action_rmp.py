#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re015-signed-action-rmp (#115).

Logic ops occur in the pinned body (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): the signed-action body 0x2406120..0x24064e4 has
4180f401 (xor r12b,1) at 0x2406144 and 4180cc85 (or r12b,0x85) at
0x240614c. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are
set from the result and AF is architecturally undefined (Intel SDM).
The interpreter tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_signed_action_rmp_115 as sa  # noqa: E402


class Re015SignedActionRmpLogicUndefAf(unittest.TestCase):
    def make(self):
        return sa.Machine(None)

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


if __name__ == "__main__":
    unittest.main()
