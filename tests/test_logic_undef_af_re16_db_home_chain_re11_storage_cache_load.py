#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re16-db-home-chain / re11-storage-cache-load (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re16_db_home_chain115 0x38b3830..0x38b3ac1 has 16
and/or/xor/test hits (e.g. 84c0 test al,al at 0x38b389a, 31c9 xor
ecx,ecx at 0x38b3954), 0x44681e0..0x4468b62 has 53 hits and
0x38b3ad0..0x38b3f8c has 16 hits; re11_storage_cache_load115
0x433bcf0..0x433c5c9 has 60 hits (e.g. 4d85ed test r13,r13 at
0x433bd42, 48335120 xor rsi,[rbx+0x20] at 0x433bd98, 4821ca and
rdx,rcx at 0x433bdd8) and map entry 0x3ed6d80..0x3ed6edc has 12 hits.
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
import re16_db_home_chain115 as dbhome  # noqa: E402
import re11_storage_cache_load115 as cacheload  # noqa: E402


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


class DbHomeChainLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = dbhome


class StorageCacheLoadLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = cacheload



class MulImulDivBsrUndefAf(unittest.TestCase):
    """AF is undefined after mul/imul/div/bsr too (Intel SDM); those
    arms must poison it instead of keeping the previous value."""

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

    def test_re16_mul_imul_div_bsr_poison_af(self):
        self.assertIsNone(self.drive(dbhome, 0xF7, 4))       # mul r/m
        self.assertIsNone(self.drive(dbhome, 0x6B, 3, 7))    # imul r, r/m, imm8
        self.assertIsNone(self.drive(dbhome, 0xF7, 6))       # div r/m
        self.assertIsNone(self.drive(dbhome, 0x0FBD, 3))     # bsr r, r/m

    def test_re11_imul_poisons_af(self):
        self.assertIsNone(self.drive(cacheload, 0x6B, 3, 7))


if __name__ == "__main__":
    unittest.main()
