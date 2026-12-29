#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in bootstrap-range / varint-size-state (#115).

TEST occurs in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
bootstrap_range_115 body 0x5a88391..0x5a883c4 has 4084d6
(test sil, dl) at 0x5a883ab; varint_size_state_115 site
0x29360e0..0x293617b has 84d2 (test dl, dl) at 0x2936115,
0x2936139 and 0x2936157.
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
import bootstrap_range_115 as boot  # noqa: E402
import varint_size_state_115 as varint  # noqa: E402

MODULES = (boot, varint)


def machine(mod, code="4831c0"):
    # A bare Image shell: alu/logic_flags need no bytes, and the
    # xor r,r step test only needs fetch over a tiny .text.
    cpu = mod.cpu
    image = object.__new__(cpu.Image)
    image.data = bytes.fromhex(code)
    image.text_va, image.text_off, image.text_size = 0x1000, 0, len(image.data)
    image.cache = {}
    image.sections = {}
    image.rodata = (0, 0, 0)
    m = mod.Machine(image)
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

    def test_unknown_test_operand_step_poisons_af(self):
        # Parent bypasses logic_flags() when a TEST operand is
        # unknown (flags=[None]*5 for 84/85 and A8/A9); AF must
        # still be poisoned, not keep its previous value.
        for mod in MODULES:
            for code in ("4885c0", "a901000000"):  # test rax,rax / test eax,1
                m = machine(mod, code)  # rax unknown (known mask 0)
                m.af = True
                m.pc = 0x1000
                m.step()
                self.assertIsNone(m.af, (mod.__name__, code))
                self.assertEqual(m.flags, [None] * 5, (mod.__name__, code))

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


if __name__ == "__main__":
    unittest.main()
