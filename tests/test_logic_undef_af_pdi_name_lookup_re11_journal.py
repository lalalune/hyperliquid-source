#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in PDI name lookup + EVM journal (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): PDI lookup 0x421a8b0..0x421a9cc has 6 and/or/xor/test
hits (test 4d85ed @0x421a8cf, xor 4531f6 @0x421a8ee, test 4885c0
@0x421a95e); journal revert copies 0x29710e0..0x29712bc,
0x4322f30..0x432310c, 0x5463410..0x54635ec have 3 each (xor 31c9,
test 4885f6, xor 31d2) and journal write 0x29712c0..0x29714e4 has 14
(xor 49338fe8000000 @0x29712fb). No CVTDQ2PD (f30fe6/660fe6) in any
of these bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF
are set from the result and AF is architecturally undefined (Intel
SDM). Neither evaluator tracked AF at all, so AF was missing/stale as
if defined. add/sub/cmp/inc/adc/sbb define AF as the bit-3
carry/borrow, including carry-in; an undefined (None) CF poisons AF
and adc/sbb with undefined CF are refused.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import pdi_name_lookup115 as pdi  # noqa: E402
import re11_journal115 as journal  # noqa: E402


def machine():
    m = journal.JournalTrace.__new__(journal.JournalTrace)
    m.af = False
    m.cf = False
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIn("self.af = False",
                      inspect.getsource(journal.JournalTrace.reset))
        self.assertIn("'AF': 0", inspect.getsource(pdi.run_body))

    def test_logic_poisons_af(self):
        m = machine()
        m.flags_add(0x0F, 1, 32)
        self.assertIs(m.af, True)
        m.flags_logic(0, 32)
        self.assertIsNone(m.af)
        self.assertIn("flags['AF'] = None", inspect.getsource(pdi.run_body))

    def test_add_sub_define_af(self):
        m = machine()
        m.flags_add(0x0F, 1, 32)
        self.assertIs(m.af, True)
        m.flags_add(0x01, 1, 32)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 32)
        self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 32)
        self.assertIs(m.af, False)
        self.assertIn("flags['AF'] = int((a & 0xF) < (b & 0xF))",
                      inspect.getsource(pdi.run_body))

    def test_adc_sbb_carry_in_defines_af(self):
        m = machine()
        m.cf = True
        m.flags_adc(0x0E, 1, 32)
        self.assertIs(m.af, True)
        m.cf = True
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)
        m.cf = False
        m.flags_adc(0x0E, 1, 32)
        self.assertIs(m.af, False)

    def test_undefined_cf_poisons_af_and_refuses_adc_sbb(self):
        m = machine()
        m.cf = None
        with self.assertRaises(Exception):
            m.flags_adc(1, 1, 32)
        self.assertIsNone(m.af)
        m.af = True
        m.cf = None
        with self.assertRaises(Exception):
            m.flags_sbb(1, 1, 32)
        self.assertIsNone(m.af)


if __name__ == "__main__":
    unittest.main()
