#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11-blockhash-create / re11-call-family (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re11_blockhash_create115 blockhash 0x2995350..0x29956b5
has 4d85e4 (test r12,r12) at 0x2995362 and 31ed (xor ebp,ebp) at
0x29953a4 (29 hits; blockhash2 0x29951e0 12 hits, create 0x299bea0
25 hits incl. 4885c0 test rax,rax at 0x299bf96, create2 0x299b760
28 hits); re11_call_family115 range helper 0x29998f0..0x2999afd has
4d85e4 (test r12,r12) at 0x2999993 and 4183e01f (and r8d,0x1f) at
0x29999c0 (15 hits).
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
evaluators tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_blockhash_create115 as payer  # noqa: E402
import re11_call_family115 as transfer  # noqa: E402


class LogicUndefAf:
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
        m.cf = True
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)


class BlockhashCreateLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = payer


class CallFamilyLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = transfer



class MulImulRolDivUndefAf(unittest.TestCase):
    """AF is also undefined after mul/imul/rol/div (Intel SDM); the
    arms must poison it instead of keeping the previous value."""

    def drive(self, mod, op, reg, imm=0):
        m = mod.Machine(None)
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.regs[0], m.regs[1], m.regs[2] = 100, 7, 0
        form = {"op": op, "size": 64, "len": 4, "reg": reg, "rm": ("r", 1),
                "imm": imm, "rex": 8, "r": 0, "rep": False, "f2": False,
                "p66": False, "target": 0, "fs": False}
        m.cache[0x1000] = form
        m.step(0x1000)
        return m.af

    def check(self, mod, ops):
        if "mul" in ops:
            self.assertIsNone(self.drive(mod, 0xF7, 4))       # mul r/m
        if "imul" in ops:
            self.assertIsNone(self.drive(mod, 0x6B, 3, 7))    # imul r, r/m, imm8
        if "rol" in ops:
            self.assertIsNone(self.drive(mod, 0xC1, 0, 1))    # rol r/m, 1
        if "div" in ops:
            self.assertIsNone(self.drive(mod, 0xF7, 6))       # div r/m

    def test_payer_poisons_af(self):
        self.check(payer, "mul imul rol div".split())

    def test_transfer_poisons_af(self):
        self.check(transfer, "mul imul rol".split())


if __name__ == "__main__":
    unittest.main()
