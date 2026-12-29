#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in blst field-ops / modarith-exec (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): node115_blst_field_ops sgn0_pty_mod_384x window
0x5d25560..0x5d25671 has 20 and/or/xor/test hits (4d09c8 or r8,rcx
at 0x5d25585, 4831ff xor rdi,rdi at 0x5d25597) and cneg_mod_384
0x5d25100..0x5d251d9 has 12; node115_blst_modarith_exec FDE bodies
cneg_mod_384 0x5d25100..0x5d251d9 (12 hits), sgn0_pty_mod_384x
0x5d25560..0x5d25671 (20 hits, 4831ff xor rdi,rdi at 0x5d25597) and
mul_by_1_plus_i_mod_384x 0x5d25340..0x5d254c9 (6 hits). For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. add/adc/sub/sbb/cmp, neg and inc/dec
define AF; shifts and shld/shrd (AF undefined) poison it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_blst_field_ops as field  # noqa: E402
import node115_blst_modarith_exec as modarith  # noqa: E402


class LogicUndefAfMixin:
    def make(self):
        raise NotImplementedError

    def test_af_initialised(self):
        self.assertEqual(self.make().af, 0)

    def test_logic_poison_af(self):
        m = self.make()
        m.alu("add", 0xF, 1, 32)
        self.assertEqual(m.af, 1)
        m.alu("xor", 0xFF, 0x0F, 32)
        self.assertIsNone(m.af)
        m.alu("and", 0xFF, 0x0F, 32)
        self.assertIsNone(m.af)
        m.alu("or", 0xF0, 0x0F, 32)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        m.alu("add", 0xE, 1, 32)
        self.assertEqual(m.af, 0)
        m.alu("sub", 0x10, 1, 32)
        self.assertEqual(m.af, 1)
        m.alu("cmp", 0x11, 1, 32)
        self.assertEqual(m.af, 0)

    def test_adc_sbb_carry_in_define_af(self):
        m = self.make()
        m.cf = 1
        m.alu("adc", 0xF, 0, 32)
        self.assertEqual(m.af, 1)
        m.cf = 0
        m.alu("adc", 0xF, 0, 32)
        self.assertEqual(m.af, 0)
        m.cf = 1
        m.alu("sbb", 0x10, 0, 32)
        self.assertEqual(m.af, 1)
        m.cf = 0
        m.alu("sbb", 0x10, 0, 32)
        self.assertEqual(m.af, 0)


class BlstFieldOpsLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    def make(self):
        return field.Cpu(None, None)


class BlstModarithExecLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    def make(self):
        return modarith.Cpu(None)


if __name__ == "__main__":
    unittest.main()
