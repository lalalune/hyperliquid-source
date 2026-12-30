#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in EVM block-header vec + RE-011 arith/EXP/bitwise (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): block-header keyed writer 0x233b960..0x233bae7 has 7
and/or/xor/test hits (or-imm 4883c904 @0x233b9d5, test 4885f6
@0x233b9e0), RawVec reserve 0x231e050..0x231e0de has 3 (test 4d85c0
@0x231e05a, xor 31ff @0x231e05f); EXP 0x298f6a0..0x298f7ed has 12
(xor-imm 83f00f @0x298f6e9, test 4885d2 @0x298f718), its helper
0x29fcfb0..0x29fd23f has 7 (xor 31c0 @0x29fcfc5), MUL
0x298f7f0..0x298f8ec has 1 (xor 31c0 @0x298f8dc). No CVTDQ2PD
(f30fe6/660fe6) in any of these bodies. For AND/OR/XOR/TEST, OF and
CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Neither evaluator tracked AF
at all, so AF was missing/stale as if defined. add/sub/cmp/adc/sbb
define AF as the bit-3 carry/borrow, including carry-in; an
adc/sbb with undefined (None) CF are refused without mutating AF.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_block_header_vec_115 as header  # noqa: E402
import re11_arith_exp_bitwise115 as arith  # noqa: E402

CLASSES = (header.Machine, arith.Machine)


def machine(cls):
    m = cls.__new__(cls)
    m.af = False
    m.cf = False
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for cls in CLASSES:
            m = cls.__new__(cls)
            m.reset()
            self.assertIs(m.af, False)
            m.af = None
            m.reset()
            self.assertIs(m.af, False)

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

    def test_undefined_cf_refuses_adc_sbb_without_mutating_af(self):
        # A refused instruction never executed, so it must not mutate
        # machine state: AF keeps its prior value on the fail path.
        for cls in CLASSES:
            m = machine(cls)
            m.cf = None
            with self.assertRaises(Exception):
                m.flags_adc(1, 1, 32)
            self.assertIs(m.af, False)
            m.af = True
            m.cf = None
            with self.assertRaises(Exception):
                m.flags_sbb(1, 1, 32)
            self.assertIs(m.af, True)


if __name__ == "__main__":
    unittest.main()
