#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in evm-arith-opcodes / evm-log-opcodes (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): evm_arith_opcodes_115 handler 0x432cf70..0x432d0e0
has 31ff (xor edi,edi) at 0x432cfd5 and 4883e1f8 (and rcx,-8) at
0x432cfdc (16 hits); evm_log_opcodes_115 LOG0 handler
0x4330700..0x43309d5 has 4d85f6 (test r14,r14) at 0x433079f and
83e21f (and edx,0x1f) at 0x43307cc (12 hits; LOG2 14 hits, memory
expansion 0x45244c0..0x452465e 8 hits). For AND/OR/XOR/TEST, OF and
CF are cleared, SF/ZF/PF are set from the result and AF is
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
import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_log_opcodes_115 as log  # noqa: E402


class ArithLogicUndefAf(unittest.TestCase):
    def make(self):
        return arith.XMachine(None)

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


class LogLogicUndefAf(unittest.TestCase):
    def make(self):
        return log.Machine(None)

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_logic_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.flags_logic(0, 32)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        m.flags_add(0xE, 1, 32)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 32)
        self.assertIs(m.af, True)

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
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)


if __name__ == "__main__":
    unittest.main()
