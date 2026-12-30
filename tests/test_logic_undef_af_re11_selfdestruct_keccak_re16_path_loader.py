#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11 selfdestruct/keccak + re16 path loader (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): SELFDESTRUCT 0x2991290..0x2991cbb and twin
0x2991cc0..0x29926eb each have 64 and/or/xor/test hits (e.g. test
4885c0 @0x29912b5, xor 4531c0 @0x2991325, xor-imm 83f10f @0x2991403);
KECCAK256 0x29982d0..0x2998622 has 12 (or 4b0b442ce8 @0x2998319,
and-imm 4183e21f @0x299833f); path loader 0x422e410..0x422e72c has
19 (test 84c0 @0x422e448, xor 31c0 @0x422e4cb) and its real
eq_ignore_ascii_case callee 0x159fca0..0x159fde1 has 8. No CVTDQ2PD
(f30fe6/660fe6) in any of these bodies. For AND/OR/XOR/TEST, OF and
CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Neither evaluator tracked AF
at all, so AF was missing/stale as if defined. add/sub/cmp/adc/sbb
define AF as the bit-3 carry/borrow, including carry-in; an
undefined (None) CF poisons AF and adc/sbb with undefined CF are
refused.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_selfdestruct_keccak115 as sd  # noqa: E402
import re16_path_loader115 as loader  # noqa: E402


def machines():
    out = []
    for cls in (sd.Machine, loader.EqTrace):
        m = cls.__new__(cls)
        m.af = False
        m.cf = False
        out.append(m)
    return out


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised_on_reset(self):
        self.assertIn("self.af = False", inspect.getsource(sd.Machine.reset))
        self.assertIn("self.af = False", inspect.getsource(loader.EqTrace.reset))

    def test_logic_poisons_af(self):
        for m in machines():
            m.flags_add(0x0F, 1, 32)
            self.assertIs(m.af, True)
            m.flags_logic(0, 32)
            self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        for m in machines():
            m.flags_add(0x0F, 1, 32)
            self.assertIs(m.af, True)
            m.flags_add(0x01, 1, 32)
            self.assertIs(m.af, False)
            m.flags_sub(0x10, 1, 32)
            self.assertIs(m.af, True)
            m.flags_sub(0x11, 1, 32)
            self.assertIs(m.af, False)

    def test_adc_sbb_carry_in_defines_af(self):
        for m in machines():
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
        for m in machines():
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
