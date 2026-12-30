#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re015-rmp-seq-newtype + re8-quorum-count (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
rmp seq-newtype body 0x226bd40..0x226c670 linear-decodes with 55
and/or/xor/test hits (xor 483302 @0x226bd69, test 4885d2 @0x226bdab,
and-imm 81e20101ff00 @0x226bf12); quorum body 0x595bc40 has test
84c0 @0x595bc63. No CVTDQ2PD (f30fe6/660fe6) in either window.
For AND/OR/XOR/TEST, OF/CF are cleared, SF/ZF/PF come from the
result and AF is architecturally undefined (Intel SDM). Neither
evaluator tracked AF in its logic path (re015 flags_logic and re8
set_logic had no af; re8 only cleared af in ucomis/popcnt), so AF
was missing/stale as if defined. add/adc/sub/sbb/cmp define AF as
the bit-3 carry/borrow, including carry-in.
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_rmp_seq_newtype_115 as seq
import re8_quorum_count115 as quorum

class LogicUndefAfTest(unittest.TestCase):
    def test_seq_logic_poisons_af(self):
        m = seq.Machine(None); self.assertIs(m.af, False)
        m.flags_add(0x0f, 0x01, 32); self.assertIs(m.af, True)
        m.flags_logic(0xf0, 32); self.assertIsNone(m.af)
    def test_seq_arith_defines_af(self):
        m = seq.Machine(None)
        m.flags_add(0x01, 0x01, 32); self.assertIs(m.af, False)
        m.flags_sub(0x10, 0x01, 32); self.assertIs(m.af, True)
        m.flags_sub(0x11, 0x01, 32); self.assertIs(m.af, False)
    def test_seq_adc_sbb_carry_in(self):
        m = seq.Machine(None); m.cf = True
        m.flags_adc(0x0f, 0x00, 32); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0x00, 32); self.assertIs(m.af, True)
    def test_quorum_logic_poisons_af(self):
        m = quorum.Machine(None); self.assertIs(m.af, False)
        m.add_sub(0x0f, 0x01, 0, 4, False); self.assertIs(m.af, True)
        m.set_logic(0xf0, 4); self.assertIsNone(m.af)
    def test_quorum_arith_defines_af(self):
        m = quorum.Machine(None)
        m.add_sub(0x01, 0x01, 0, 4, False); self.assertIs(m.af, False)
        m.add_sub(0x10, 0x01, 0, 4, True); self.assertIs(m.af, True)
        m.add_sub(0x0f, 0x00, 1, 4, False); self.assertIs(m.af, True)
        m.add_sub(0x10, 0x00, 1, 4, True); self.assertIs(m.af, True)
if __name__ == "__main__":
    unittest.main()
