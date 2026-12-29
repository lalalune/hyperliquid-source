#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in order-host-checks / order-value-lookups (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode with the shared decimal_scaled_u64 decoder):
order_host_checks_115 check_a 0x3c11a70 has 4885d2 (test rdx,rdx) at
0x3c11aad and 31c0 (xor eax,eax) at 0x3c11b49; order_value_lookups_115
state_lookup 0x2a8a770 has 4885db (test rbx,rbx) at 0x2a8a782, 31c0
(xor eax,eax) at 0x2a8a7bf and 85c9 (test ecx,ecx) at 0x2a8a7d7.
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
import order_host_checks_115 as host  # noqa: E402
import order_value_lookups_115 as lookups  # noqa: E402

MODULES = (host, lookups)


def machine(mod):
    cpu = mod.cpu
    image = object.__new__(cpu.Image)
    image.data = bytes.fromhex("4831c0")  # xor rax, rax
    image.text_va, image.text_off, image.text_size = 0x1000, 0, 3
    image.cache = {}
    image.sections = {}
    image.rodata = (0, 0, 0)
    image.slots = {}
    m = mod.Machine(image, {})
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

    def test_adc_sbb_unknown_carry_boundary_poisons_af(self):
        # CF poisoned (flags[0] is None): parent alu() raises on the
        # unknown carry, but AF must not keep a concrete stale value
        # when the nibble boundary makes AF depend on that carry.
        for mod in MODULES:
            m = machine(mod)
            m.af = False
            m.flags[0] = None
            with self.assertRaises(Exception, msg=mod.__name__):
                m.alu(2, 0, 15, 64)  # adc: nibble sum 0xf, AF = carry-in
            self.assertIsNone(m.af, mod.__name__)
            m = machine(mod)
            m.af = False
            m.flags[0] = None
            with self.assertRaises(Exception, msg=mod.__name__):
                m.alu(3, 0x10, 0x10, 64)  # sbb: equal nibbles, AF = carry-in
            self.assertIsNone(m.af, mod.__name__)
            # Away from the boundary AF is the same for either carry.
            m = machine(mod)
            m.flags[0] = None
            with self.assertRaises(Exception, msg=mod.__name__):
                m.alu(2, 0, 14, 64)
            self.assertIs(m.af, False, mod.__name__)
            m = machine(mod)
            m.flags[0] = None
            with self.assertRaises(Exception, msg=mod.__name__):
                m.alu(3, 0x11, 0x10, 64)
            self.assertIs(m.af, False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
