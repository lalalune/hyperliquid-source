#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in daycount-rust/u32-reader-rust (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): daycount115_rust native body 0x1628f50..0x16290ca
has 31c0 (xor eax,eax) at 0x1628f51, 81e1b13a0200 (and ecx,0x23ab1)
at 0x1628f88 and 09c7 (or edi,eax) at 0x1629069 (6 logic/test hits);
u32_reader115_rust copy_a body 0x2cd79c0..0x2cd7ab3 has 31d2
(xor edx,edx) at 0x2cd7a5e and its slow path 0x5822490..0x58225b5
has 4885c0 (test rax,rax) at 0x5822495 (3 test hits). For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters subclass evm_amount_scale.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither subclass initialised AF
nor poisoned it on the logic/test paths (including the xor r,r
shortcut), so AF was missing/stale as if defined. adc/sbb with an
unknown carry-in must likewise poison AF instead of leaving the
previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import daycount115_rust as daycount  # noqa: E402
import u32_reader115_rust as reader  # noqa: E402

RAX = ("r", 0, 8)


def make(cls):
    return cls([], None, {})


CLASSES = (daycount.DateMachine, reader.ReaderMachine)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for cls in CLASSES:
            self.assertIs(make(cls).af, False, cls.__name__)

    def test_and_or_xor_test_poison_af(self):
        for cls in CLASSES:
            for name in ("i_and", "i_or", "i_xor", "i_test"):
                m = make(cls)
                m.setreg(0, 0xF0)
                m.af = True
                getattr(m, name)([RAX, ("i", 0x0F)])
                self.assertIsNone(m.af, (cls.__name__, name))
                self.assertIs(m.cf, False, (cls.__name__, name))
                self.assertIs(m.of, False, (cls.__name__, name))
            m = make(cls)  # xor r,r shortcut bypasses logic()
            m.setreg(0, 0xF0)
            m.af = True
            m.i_xor([RAX, RAX])
            self.assertIsNone(m.af, cls.__name__)

    def test_add_cmp_define_af_after_logic(self):
        for cls in CLASSES:
            m = make(cls)
            m.setreg(0, 5)
            m.i_xor([RAX, ("i", 5)])
            self.assertIsNone(m.af, cls.__name__)
            m.setreg(0, 1)
            m.i_add([RAX, ("i", 15)])  # nibble carry
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x10)
            m.i_cmp([RAX, ("i", 1)])  # nibble borrow
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x11)
            m.i_cmp([RAX, ("i", 1)])  # no borrow
            self.assertIs(m.af, False, cls.__name__)
            m.setreg(0, 0)
            m.cf = True
            m.i_adc([RAX, ("i", 15)])  # carry-in: nibble carry
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x10)
            m.cf = True
            m.i_sbb([RAX, ("i", 0)])  # carry-in: nibble borrow
            self.assertIs(m.af, True, cls.__name__)

    def test_adc_sbb_unknown_carry_poison_af(self):
        for cls in CLASSES:
            for name in ("i_adc", "i_sbb"):
                m = make(cls)
                m.setreg(0, 1)
                m.af = True
                m.cf = None  # unknown carry-in
                with self.assertRaises(Exception, msg=(cls.__name__, name)):
                    getattr(m, name)([RAX, ("i", 1)])
                self.assertIsNone(m.af, (cls.__name__, name))


class IncDecNegShiftAf(unittest.TestCase):
    def test_inc_dec_neg_define_af(self):
        for cls in CLASSES:
            for val, exp in ((0x0F, True), (0x10, False)):
                m = make(cls); m.setreg(0, val); m.af = not exp; m.cf = True
                m.i_inc([RAX]); self.assertIs(m.af, exp, (cls.__name__, val)); self.assertIs(m.cf, True)
            for val, exp in ((0x10, True), (0x11, False)):
                m = make(cls); m.setreg(0, val); m.af = not exp; m.cf = False
                m.i_dec([RAX]); self.assertIs(m.af, exp, (cls.__name__, val)); self.assertIs(m.cf, False)
            for val, exp in ((0x01, True), (0x10, False), (0, False)):
                m = make(cls); m.setreg(0, val); m.af = not exp
                m.i_neg([RAX]); self.assertIs(m.af, exp, (cls.__name__, val))

    def test_shift_poison_af_nonzero_count_only(self):
        for cls in CLASSES:
            for name in ("i_shl", "i_shr", "i_sar"):
                m = make(cls); m.setreg(0, 0x10); m.af = True
                getattr(m, name)([RAX, ("i", 1)]); self.assertIsNone(m.af, (cls.__name__, name))
                m = make(cls); m.setreg(0, 0x10); m.af = True
                getattr(m, name)([RAX, ("i", 64)]); self.assertIs(m.af, True, (cls.__name__, name))
            m = make(cls); m.setreg(0, 0x10); m.setreg(1, 0x20); m.af = True
            m.i_shld([RAX, ("r", 1, 8), ("i", 1)]); self.assertIsNone(m.af, cls.__name__)

if __name__ == "__main__":
    unittest.main()
