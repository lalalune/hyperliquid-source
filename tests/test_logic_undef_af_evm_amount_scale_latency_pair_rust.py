#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in evm-amount-scale + latency-pair (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): latency lane0 window 0x51c9b26..0x51c9b75 and lane1
0x51c9b9b..0x51c9c06 each have 4 and/test hits (test 4885c0, test
85d2, and 4020ce, test 84c9). No CVTDQ2PD (f30fe6/660fe6) in either
window. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set
from the result and AF is architecturally undefined (Intel SDM).
Neither evaluator tracked AF at all, so AF was missing/stale as if
defined. add/sub/cmp/inc/dec (and adc/sbb via carry-in in the result)
define AF as the bit-3 carry/borrow.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
sys.modules.setdefault("capstone", types.ModuleType("capstone"))  # oracle()-only dep
import evm_amount_scale as eas  # noqa: E402
import node115_latency_pair_rust as lat  # noqa: E402

RAX = ('r', 0, 8)
RCX = ('r', 1, 8)


def eas_machine():
    m = eas.Machine([], None, {})
    m.setreg(0, 0x0F)
    m.setreg(1, 0x01)
    return m


class EvmAmountScaleAF(unittest.TestCase):
    def test_reset_af_undefined(self):
        self.assertIsNone(eas_machine().af)

    def test_add_defines_af_then_logic_poisons(self):
        m = eas_machine()
        m.i_add([RAX, RCX])  # 0x0F + 1: carry out of bit 3
        self.assertIs(m.af, True)
        m.i_and([RAX, RCX])
        self.assertIsNone(m.af)
        m.i_add([RAX, ('i', 1)])
        m.i_test([RAX, RAX])
        self.assertIsNone(m.af)

    def test_xor_self_poisons_and_sub_inc_dec_define(self):
        m = eas_machine()
        m.setreg(0, 0x10)
        m.i_sub([RAX, ('i', 1)])  # borrow out of bit 3
        self.assertIs(m.af, True)
        m.i_xor([RAX, RAX])
        self.assertIsNone(m.af)
        m.setreg(0, 0x0F)
        m.i_inc([RAX])
        self.assertIs(m.af, True)
        m.i_dec([RAX])  # 0x10 - 1 borrows out of bit 3
        self.assertIs(m.af, True)
        m.i_or([RAX, RCX])
        self.assertIsNone(m.af)


    def test_add_sub_af_bit4_not_bit3(self):
        # 0x08+0x08 carries out of the low nibble (AF=True) although
        # bit 3 of (a^b^res)=0x10 is 0; 0x10-0x08 borrows likewise.
        m = eas_machine()
        m.setreg(0, 0x08)
        m.setreg(1, 0x08)
        m.i_add([RAX, RCX])
        self.assertIs(m.af, True)
        m.setreg(0, 0x10)
        m.i_sub([RAX, RCX])
        self.assertIs(m.af, True)
        m.setreg(0, 0x08)
        m.i_inc([RAX])  # low nibble 8 -> 9, no carry
        self.assertIs(m.af, False)
        m.i_dec([RAX])  # low nibble 9 -> 8, no borrow
        self.assertIs(m.af, False)

    def test_shifts_poison_af_zero_count_preserves(self):
        m = eas_machine()
        m.i_add([RAX, RCX])
        self.assertIs(m.af, True)
        m.i_shl([RAX, ('i', 0)])  # count 0: flags unchanged
        self.assertIs(m.af, True)
        m.i_shl([RAX, ('i', 1)])
        self.assertIsNone(m.af)
        m.i_add([RAX, ('i', 1)])
        m.i_shr([RAX, ('i', 1)])
        self.assertIsNone(m.af)
        m.i_add([RAX, ('i', 1)])
        m.i_sar([RAX, ('i', 1)])
        self.assertIsNone(m.af)
        m.i_add([RAX, ('i', 1)])
        m.i_shld([RAX, RCX, ('i', 1)])
        self.assertIsNone(m.af)
        m.i_add([RAX, ('i', 1)])
        m.i_bsr([RAX, RCX])
        self.assertIsNone(m.af)


class LatencyPairAF(unittest.TestCase):
    def machine(self):
        m = lat.Machine.__new__(lat.Machine)
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.af = None  # reset state: AF undefined until defined
        return m

    def test_reset_af_undefined(self):
        # __init__/Engine.run reset AF to None (undefined), matching the
        # evm_amount_scale copy; neither may present defined-zero False.
        src = (Path(__file__).resolve().parents[1] / "tools"
               / "node115_latency_pair_rust.py").read_text()
        self.assertIn("self.af=None", src)
        self.assertIn("m.af=None", src)
        self.assertNotIn("af=False", src)
        self.assertIsNone(self.machine().af)

    def test_logic_poisons_af(self):
        m = self.machine()
        m.set_logic(0, 8)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.machine()
        self.assertEqual(m.add_sub(0x0F, 1, 0, 8, False), 0x10)
        self.assertIs(m.af, True)
        m.set_logic(1, 8)
        self.assertIsNone(m.af)
        self.assertEqual(m.add_sub(0x10, 1, 0, 8, True), 0x0F)
        self.assertIs(m.af, True)
        self.assertEqual(m.add_sub(0x01, 1, 0, 8, False), 0x02)
        self.assertIs(m.af, False)
        # Bit-4 cases: 0x08+0x08 carries, 0x10-0x08 borrows.
        self.assertEqual(m.add_sub(0x08, 0x08, 0, 8, False), 0x10)
        self.assertIs(m.af, True)
        self.assertEqual(m.add_sub(0x10, 0x08, 0, 8, True), 0x08)
        self.assertIs(m.af, True)


if __name__ == "__main__":
    unittest.main()
