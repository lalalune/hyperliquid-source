#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in packed-word-step / amount-wrappers (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): packed_word_step115_rust step body
0x4770f40..0x47710d9 has a801 (test al,1) at 0x4770f70, 31c9
(xor ecx,ecx) at 0x4770fe5 and 4885c0 (test rax,rax) at 0x4770ff1
(5 logic/test hits; constructor 0x47710e0..0x477165a likewise 15);
amount_wrappers_115 w4a wrapper 0x3be28a0..0x3be2a47 has 84c0
(test al,al) at 0x3be28dd, 4885c0 (test rax,rax) at 0x3be2922 and
31c0 (xor eax,eax) at 0x3be2a23 (4 hits). For AND/OR/XOR/TEST, OF
and CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). PermitMachine subclasses
evm_amount_scale.Machine and the amount wrappers ran the bare
decimal_scaled_u64.Machine; both bases track cf/zf/sf/of/pf but no
AF at all, and neither interpreter initialised AF nor poisoned it on
the logic/test paths, so AF was missing/stale as if defined.
adc/sbb with an unknown carry-in must likewise poison AF instead
of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import amount_wrappers_115 as amount  # noqa: E402
import packed_word_step115_rust as packed  # noqa: E402

RAX = ("r", 0, 8)


class PackedLogicUndefAf(unittest.TestCase):
    def make(self):
        return packed.PermitMachine([], None, {})

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_and_or_xor_test_poison_af(self):
        for name in ("i_and", "i_or", "i_xor", "i_test"):
            m = self.make()
            m.setreg(0, 0xF0)
            m.af = True
            getattr(m, name)([RAX, ("i", 0x0F)])
            self.assertIsNone(m.af, name)
            self.assertIs(m.cf, False, name)
            self.assertIs(m.of, False, name)
        m = self.make()  # xor r,r shortcut bypasses logic()
        m.setreg(0, 0xF0)
        m.af = True
        m.i_xor([RAX, RAX])
        self.assertIsNone(m.af)

    def test_add_cmp_define_af_and_unknown_carry_poisons(self):
        m = self.make()
        m.setreg(0, 5)
        m.i_xor([RAX, ("i", 5)])
        self.assertIsNone(m.af)
        m.setreg(0, 1)
        m.i_add([RAX, ("i", 15)])  # nibble carry
        self.assertIs(m.af, True)
        m.setreg(0, 0x10)
        m.i_cmp([RAX, ("i", 1)])  # nibble borrow
        self.assertIs(m.af, True)
        m.setreg(0, 0x11)
        m.i_cmp([RAX, ("i", 1)])  # no borrow
        self.assertIs(m.af, False)
        m.setreg(0, 0)
        m.cf = True
        m.i_adc([RAX, ("i", 15)])  # carry-in: nibble carry
        self.assertIs(m.af, True)
        m.setreg(0, 0x10)
        m.cf = True
        m.i_sbb([RAX, ("i", 0)])  # carry-in: nibble borrow
        self.assertIs(m.af, True)
        for name in ("i_adc", "i_sbb"):
            m = self.make()
            m.setreg(0, 1)
            m.af = True
            m.cf = None  # unknown carry-in
            with self.assertRaises(Exception, msg=name):
                getattr(m, name)([RAX, ("i", 1)])
            self.assertIsNone(m.af, name)


class AmountLogicUndefAf(unittest.TestCase):
    # alu kinds: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp
    def make(self):
        return amount.Machine(None)

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_and_or_xor_test_poison_af(self):
        for kind in (1, 4, 6):  # or, and, xor
            m = self.make()
            m.af = True
            m.alu(kind, 0xF0, 0x0F, 64)
            self.assertIsNone(m.af, kind)
            self.assertIs(m.flags[0], False, kind)  # CF
            self.assertIs(m.flags[3], False, kind)  # OF
        m = self.make()
        m.af = True
        m.logic_flags(0xF0 & 0x0F, 64)  # test path
        self.assertIsNone(m.af)
        m = self.make()
        m.af = True
        m.alu(0, None, 1, 64)  # unknown operand
        self.assertIsNone(m.af)

    def test_add_cmp_define_af_and_unknown_carry_poisons(self):
        m = self.make()
        m.alu(6, 5, 5, 64)  # xor
        self.assertIsNone(m.af)
        m.alu(0, 1, 15, 64)  # add: nibble carry
        self.assertIs(m.af, True)
        m.alu(7, 0x10, 1, 64)  # cmp: nibble borrow
        self.assertIs(m.af, True)
        m.alu(7, 0x11, 1, 64)  # cmp: no borrow
        self.assertIs(m.af, False)
        m.flags[0] = True
        m.alu(2, 0, 15, 64)  # adc carry-in: nibble carry
        self.assertIs(m.af, True)
        m.flags[0] = True
        m.alu(3, 0x10, 0, 64)  # sbb carry-in: nibble borrow
        self.assertIs(m.af, True)
        m.af = True
        m.flags[0] = None
        with self.assertRaises(Exception):  # adc unknown carry refused
            m.alu(2, 0, 15, 64)
        self.assertIsNone(m.af)


class IncDecNegShiftAf(unittest.TestCase):
    def make(self):
        return packed.PermitMachine([], None, {})

    def test_inc_dec_neg_define_af(self):
        for val, exp in ((0x0F, True), (0x10, False)):
            m = self.make(); m.setreg(0, val); m.af = not exp; m.cf = True
            m.i_inc([RAX]); self.assertIs(m.af, exp, val); self.assertIs(m.cf, True)
        for val, exp in ((0x10, True), (0x11, False)):
            m = self.make(); m.setreg(0, val); m.af = not exp; m.cf = False
            m.i_dec([RAX]); self.assertIs(m.af, exp, val); self.assertIs(m.cf, False)
        for val, exp in ((0x01, True), (0x10, False), (0, False)):
            m = self.make(); m.setreg(0, val); m.af = not exp
            m.i_neg([RAX]); self.assertIs(m.af, exp, val)

    def test_shift_poison_af_nonzero_count_only(self):
        for name in ("i_shl", "i_shr", "i_sar"):
            m = self.make(); m.setreg(0, 0x10); m.af = True
            getattr(m, name)([RAX, ("i", 1)]); self.assertIsNone(m.af, name)
            m = self.make(); m.setreg(0, 0x10); m.af = True
            getattr(m, name)([RAX, ("i", 64)]); self.assertIs(m.af, True, name)
        m = self.make(); m.setreg(0, 0x10); m.setreg(1, 0x20); m.af = True
        m.i_shld([RAX, ("r", 1, 8), ("i", 1)]); self.assertIsNone(m.af)

if __name__ == "__main__":
    unittest.main()
