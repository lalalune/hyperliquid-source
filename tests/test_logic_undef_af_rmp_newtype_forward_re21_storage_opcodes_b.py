#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in rmp-newtype-forward / re21-storage-opcodes-b (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): rmp_newtype_forward_115 body 0x226b570..0x226b6a2
has 31d2 (xor edx,edx) at 0x226b5b1 and 4885c0 (test rax,rax) at
0x226b5b6 (12 hits); re21_storage_opcodes_b115 SLOAD_B body
0x4330ea0..0x43310c8 has 4885c0 (test rax,rax) at 0x4330ea4 and
31d2 (xor edx,edx) at 0x4330f33 (7 hits; SSTORE_B 31 hits). For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re21_storage_opcodes_b115 as storage  # noqa: E402
import rmp_newtype_forward_115 as newtype  # noqa: E402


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

    def step_form(self, m, **form):
        base = {"op": 0x90, "rex": 0, "size": 32, "rep": False, "fs": False,
                "f2": False, "p66": False, "len": 2, "rm": ("r", 0),
                "reg": 0, "imm": 0}
        base.update(form)
        m.cache[0x1000] = base
        m.step(0x1000)

    def test_inc_dec_neg_define_af(self):
        # INC/DEC (FF /0,/1) route through flags_add/flags_sub(a, 1)
        # with CF restored; NEG (F7 /3) through flags_sub(0, a).
        m = self.make()
        m.regs[0] = 0xF
        m.cf = True
        self.step_form(m, op=0xFF, reg=0)  # inc eax: nibble carry
        self.assertIs(m.af, True)
        self.assertIs(m.cf, True)  # INC preserves CF
        m.regs[0] = 0x10
        self.step_form(m, op=0xFF, reg=1)  # dec eax: nibble borrow
        self.assertIs(m.af, True)
        m.regs[0] = 0x11
        self.step_form(m, op=0xFF, reg=1)
        self.assertIs(m.af, False)
        m.regs[0] = 1
        self.step_form(m, op=0xF7, reg=3)  # neg eax
        self.assertIs(m.af, True)
        self.assertIs(m.cf, True)
        m.regs[0] = 0
        self.step_form(m, op=0xF7, reg=3)
        self.assertIs(m.af, False)
        self.assertIs(m.cf, False)

    def test_mul_imul_rol_poison_af(self):
        # AF is undefined after MUL/IMUL/ROL (Intel SDM).
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.regs[0], m.regs[1] = 3, 5
        self.step_form(m, op=0xF7, reg=4, size=64, rm=("r", 1))  # mul r/m64
        self.assertIsNone(m.af)
        m.flags_add(0xF, 1, 32)
        m.regs[1] = 5
        self.step_form(m, op=0x6B, reg=0, rm=("r", 1), imm=3)  # imul eax, ecx, 3
        self.assertIsNone(m.af)
        m.flags_add(0xF, 1, 32)
        m.regs[0] = 0x80000000
        self.step_form(m, op=0xC1, reg=0, imm=1)  # rol eax, 1
        self.assertIsNone(m.af)


class RmpNewtypeForwardLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = newtype


class Re21StorageOpcodesBLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = storage


if __name__ == "__main__":
    unittest.main()
