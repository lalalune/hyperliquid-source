#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in decimal-from-f64 / order-gate-checks (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode with the shared decimal_scaled_u64 decoder):
decimal_from_f64_115 kernel 0x5c43c60 has 85d2 (test edx,edx) at
0x5c43c71 and 4809d0 (or rax,rdx) at 0x5c43cbc; order_gate_checks_115
resolve body 0x29aea00 has 4c09c0 (or rax,r8) at 0x29aea4a, 31d2
(xor edx,edx) at 0x29aea56 and 4885d2 (test rdx,rdx) at 0x29aea5b.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
interpreters subclass decimal_scaled_u64.Machine, whose flag list
has no AF at all, and neither subclass initialised AF nor poisoned
it on the logic/test paths, so AF was missing/stale as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_from_f64_115 as dec  # noqa: E402
import order_gate_checks_115 as gate  # noqa: E402

MODULES = (dec, gate)


def machine(mod):
    cpu = mod.cpu
    image = object.__new__(cpu.Image)
    image.data = bytes.fromhex("4831c0")  # xor rax, rax
    image.text_va, image.text_off, image.text_size = 0x1000, 0, 3
    image.cache = {}
    image.sections = {}
    image.rodata = (0, 0, 0)
    image.slots = {}
    m = mod.Machine(image, {}) if mod is gate else mod.Machine(image)
    m.flags = [True, True, True, True, True]
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(machine(mod).af, False, mod.__name__)

    def test_or_and_xor_test_poison_af(self):
        for mod in MODULES:
            for kind in (1, 4, 6):  # or, and, xor
                m = machine(mod)
                m.af = True
                m.alu(kind, 0xF0, 0x0F, 64)
                self.assertIsNone(m.af, (mod.__name__, kind))
                self.assertIs(m.flags[0], False, (mod.__name__, kind))  # CF
                self.assertIs(m.flags[3], False, (mod.__name__, kind))  # OF
            m = machine(mod)
            m.af = True
            m.logic_flags(0x1234 & 0x1234, 64)  # test path
            self.assertIsNone(m.af, mod.__name__)

    def test_xor_self_step_poisons_af(self):
        for mod in MODULES:
            m = machine(mod)
            m.af = True
            m.set_reg(mod.cpu.RAX, 0x1234)
            m.pc = 0x1000
            m.step()  # xor rax, rax shortcut in the parent
            self.assertIsNone(m.af, mod.__name__)
            self.assertEqual(m.get(mod.cpu.RAX, 64), 0, mod.__name__)

    def test_add_cmp_define_af_after_logic(self):
        for mod in MODULES:
            m = machine(mod)
            m.alu(6, 1, 1, 64)  # xor
            self.assertIsNone(m.af, mod.__name__)
            m.alu(0, 1, 15, 64)  # add: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m.alu(7, 0x10, 1, 64)  # cmp: nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m.alu(7, 0x11, 1, 64)  # cmp: no borrow
            self.assertIs(m.af, False, mod.__name__)
            m.flags[0] = True
            m.alu(2, 0, 15, 64)  # adc with carry-in: nibble carry
            self.assertIs(m.af, True, mod.__name__)


    def test_adc_sbb_poisoned_cf_poison_af(self):
        # ADC/SBB consume CF: with poisoned (undefined) carry-in, AF
        # is undefined too -- it must not be computed as if carry-in
        # were 0. Defined carry-in still defines AF (see adc above).
        for mod in MODULES:
            for kind in (2, 3):  # adc, sbb
                m = machine(mod)
                m.af = True
                m.flags[0] = None  # poisoned CF
                with self.assertRaises(mod.cpu.ToolError):
                    m.alu(kind, 0x10, 0x01, 64)
                self.assertIsNone(m.af, (mod.__name__, kind))
            m = machine(mod)
            m.flags[0] = False
            m.alu(2, 0, 15, 64)  # adc, carry-in 0: no nibble carry
            self.assertIs(m.af, False, mod.__name__)
            m = machine(mod)
            m.flags[0] = True
            m.alu(3, 0x10, 0x0F, 64)  # sbb, borrow-in: nibble borrow
            self.assertIs(m.af, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
