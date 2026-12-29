#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re16-state-compose / re015-btreeset-u32 (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re16_state_compose115 composer body
0x434b9f0..0x434bd95 has 31f6 (xor esi,esi) at 0x434bb5c and
4885f6 (test rsi,rsi) at 0x434bbc4 (7 hits); re015_btreeset_u32_115
body 0x2270e30..0x22710c2 has 31f6 (xor esi,esi) at 0x2270e74 and
4885c0 (test rax,rax) at 0x2270e79 (16 hits). For AND/OR/XOR/TEST,
OF and CF are cleared, SF/ZF/PF are set from the result and AF is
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
import re015_btreeset_u32_115 as btreeset  # noqa: E402
import re16_state_compose115 as compose  # noqa: E402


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


class Re16StateComposeLogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = compose


class Re015BtreesetU32LogicUndefAf(LogicUndefAfMixin, unittest.TestCase):
    mod = btreeset



class MulImulRolUndefAf(unittest.TestCase):
    """AF is undefined after mul/imul/rol too (Intel SDM); those arms
    must poison it instead of keeping the previous value."""

    def drive(self, mod, op, reg, imm=0):
        m = mod.Machine(None)
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.regs[0], m.regs[1], m.regs[2] = 100, 7, 0
        m.cache[0x1000] = {"op": op, "size": 64, "len": 4, "reg": reg,
                           "rm": ("r", 1), "imm": imm, "rex": 8, "r": 0,
                           "rep": False, "f2": False, "p66": False,
                           "target": 0, "fs": False}
        m.step(0x1000)
        return m.af

    def test_mul_imul_rol_poison_af(self):
        for mod in (compose, btreeset):
            self.assertIsNone(self.drive(mod, 0xF7, 4))    # mul r/m
            self.assertIsNone(self.drive(mod, 0x6B, 3, 7))  # imul r, r/m, imm8
            self.assertIsNone(self.drive(mod, 0xC1, 0, 1))  # rol r/m, 1

    def test_compose_imul_r_rm_poisons_af(self):
        self.assertIsNone(self.drive(compose, 0x0FAF, 3))  # imul r, r/m

if __name__ == "__main__":
    unittest.main()
