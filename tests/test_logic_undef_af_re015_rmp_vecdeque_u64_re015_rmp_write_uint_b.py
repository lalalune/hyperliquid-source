#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re015-rmp-vecdeque-u64 / re015-rmp-write-uint-b (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re015_rmp_vecdeque_u64_115 body 0x226c0f0..0x226c31c
has 18 and/or/xor/test hits (483302 xor rax,rdx at 0x226c11e,
4809c1 or rcx,rax at 0x226c12c, 4885f6 test rsi,rsi at 0x226c139);
re015_rmp_write_uint_b_115 write_uint 0x25e9c70..0x25e9f02 has 4
hits (84d2 test dl,dl at 0x25e9ca0, 4531ed xor r13d,r13d at
0x25e9e02). For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF
are set from the result and AF is architecturally undefined (Intel
SDM). Both interpreters tracked cf/zf/sf/of/pf but no AF at all,
and neither initialised AF nor poisoned it on the logic/test
paths, so AF was missing/stale as if defined. adc/sbb with an
unknown carry-in must likewise poison AF instead of leaving the
previous value behind, and mul/imul/rol/div/bsr (AF undefined)
poison it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_rmp_vecdeque_u64_115 as header  # noqa: E402
import re015_rmp_write_uint_b_115 as seq  # noqa: E402


class LogicUndefAfMixin:
    mod = None

    def make(self):
        return self.mod.Machine(None)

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


class Re015RmpVecdequeU64LogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = header


class Re015RmpWriteUintBLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = seq


if __name__ == "__main__":
    unittest.main()
