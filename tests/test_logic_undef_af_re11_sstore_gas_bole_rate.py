#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11-sstore-gas + bole-rate (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
SSTORE handler 0x2994990 linear-decodes with 38 and/or/xor/test hits
before 0x2995048 (xor 4531c9 @0x2994a65, test-imm f6c101 @0x2994aa7)
and its cost body 0x299f910 has 49 (test 85f6 @0x299f913, xor 31c0
@0x299f924); BOLE utilization 0x36a08b0 has xor 31c9 @0x36a08e5 and
borrow-rate 0x36a0b30 has xor 31c9 @0x36a0b62. No CVTDQ2PD
(f30fe6/660fe6) in any of those windows. For AND/OR/XOR/TEST, OF/CF
are cleared, SF/ZF/PF come from the result and AF is architecturally
undefined (Intel SDM). Neither evaluator tracked AF in its logic path
(re11 flags_logic and bole set_logic had no af; bole only cleared af
in ucomis), so AF was missing/stale as if defined. add/adc/sub/sbb/cmp
define AF as the bit-3 carry/borrow, including carry-in.
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_sstore_gas115 as sstore
import bole_rate115 as bole

class LogicUndefAfTest(unittest.TestCase):
    def test_sstore_logic_poisons_af(self):
        m = sstore.Machine(None); self.assertIs(m.af, False)
        m.flags_add(0x0f, 0x01, 32); self.assertIs(m.af, True)
        m.flags_logic(0xf0, 32); self.assertIsNone(m.af)
    def test_sstore_arith_defines_af(self):
        m = sstore.Machine(None)
        m.flags_add(0x01, 0x01, 32); self.assertIs(m.af, False)
        m.flags_sub(0x10, 0x01, 32); self.assertIs(m.af, True)
        m.flags_sub(0x11, 0x01, 32); self.assertIs(m.af, False)
    def test_sstore_adc_sbb_carry_in(self):
        m = sstore.Machine(None); m.cf = True
        m.flags_adc(0x0f, 0x00, 32); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0x00, 32); self.assertIs(m.af, True)
    def test_bole_logic_poisons_af(self):
        m = bole.Machine(None); self.assertIs(m.af, False)
        m.add_sub(0x0f, 0x01, 0, 4, False); self.assertIs(m.af, True)
        m.set_logic(0xf0, 4); self.assertIsNone(m.af)
    def test_bole_arith_defines_af(self):
        m = bole.Machine(None)
        m.add_sub(0x01, 0x01, 0, 4, False); self.assertIs(m.af, False)
        m.add_sub(0x10, 0x01, 0, 4, True); self.assertIs(m.af, True)
        m.add_sub(0x0f, 0x00, 1, 4, False); self.assertIs(m.af, True)
        m.add_sub(0x10, 0x00, 1, 4, True); self.assertIs(m.af, True)
if __name__ == "__main__":
    unittest.main()
