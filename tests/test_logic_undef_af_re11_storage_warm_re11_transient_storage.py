#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11-storage-warm / re11-transient-storage (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re11_storage_warm115 sstore 0x2977910..0x2977cc4 has
48339658030000 (xor rsi,[rbx+0x358]) at 0x297794d, 4585ff (test r15,r15)
at 0x29779ae and f6c204 (test dl,4) at 0x2977a85 (14 hits; twin
0x2977cd0 14 hits, sload 0x4e33680..0x4e33eec 62 hits incl. 4c31fa
xor r10,r15 at 0x4e336b8); re11_transient_storage115 tload
0x2994410..0x299448e has 4885db (test rbx,rbx) at 0x2994427 and 31c0
(xor eax,eax) at 0x2994477, tstore 0x2994e90 1 hit, transient lookup
0x295f490..0x295f683 23 hits incl. 48335620 xor rsi,[rbx+0x20] at
0x295f4b3.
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
import re11_storage_warm115 as storage  # noqa: E402
import re11_transient_storage115 as transient  # noqa: E402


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


class StorageWarmLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = storage


class TransientStorageLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = transient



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

    def test_storage_poisons_af(self):
        self.check(storage, "mul imul rol".split())

    def test_transient_poisons_af(self):
        self.check(transient, "mul imul rol".split())


if __name__ == "__main__":
    unittest.main()
