#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in BN254 precompiles + state-load chain (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): bn254 add 0x5c15e20..0x5c1607d has 6 and/or/xor/test
hits (xor 31c0 @0x5c15e63, test 4885c0 @0x5c15fd1), mul
0x5c16080..0x5c162ad has 6 (xor 31c0 @0x5c160c3), pairing
0x5c162b0..0x5c165a6 has 9 (xor 4531f6 @0x5c1645e); state-load loader
0x3c12800..0x3c12af5 has 20 (xor 31d2 @0x3c128c2), boundary
0x3c13520..0x3c13609 has 7 (xor 31d2 @0x3c13550) and builder
0x3c13610..0x3c136ed has 3 (xor 31d2 @0x3c13697). No CVTDQ2PD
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
import evm_bn254_precompiles_115 as bn254  # noqa: E402
import re16_state_load_chain115 as chain  # noqa: E402

CLASSES = (bn254._PsrlwMachine, getattr(chain, 'LoadChainTrace', object))


def machine(cls):
    m = cls.__new__(cls)
    m.af = False
    m.cf = False
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for cls in CLASSES:
            self.assertIn("self.af = False", inspect.getsource(cls.reset))

    def test_logic_poisons_af(self):
        for cls in CLASSES:
            m = machine(cls)
            m.flags_add(0x0F, 1, 32)
            self.assertIs(m.af, True)
            m.flags_logic(0, 32)
            self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        for cls in CLASSES:
            m = machine(cls)
            m.flags_add(0x0F, 1, 32)
            self.assertIs(m.af, True)
            m.flags_add(0x01, 1, 32)
            self.assertIs(m.af, False)
            m.flags_sub(0x10, 1, 32)
            self.assertIs(m.af, True)
            m.flags_sub(0x11, 1, 32)
            self.assertIs(m.af, False)

    def test_adc_sbb_carry_in_defines_af(self):
        for cls in CLASSES:
            m = machine(cls)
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
        for cls in CLASSES:
            m = machine(cls)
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
