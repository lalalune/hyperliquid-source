#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in bloom-legacy-probe / rmp-map-pairs (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): bloom_legacy_probe115 hash 0x61c34a0..0x61c3525 has
31d0 (xor eax,edx) at 0x61c34b2 and 4883e6fc (and rsi,-4) at
0x61c34dd (4 hits; single-key probe 0x612d930..0x612d9e4 has 8,
batched probe 0x612d7b0..0x612d929 has 12); rmp_map_pairs_115
collect 0x222a7a0..0x222ac0b has 31c9 (xor ecx,ecx) at 0x222a850,
4885c0 (test rax,rax) at 0x222a867 and 09d1 (or ecx,edx) at
0x222a882 (20 hits; twin 0x4155980..0x4155deb likewise 20). For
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
import bloom_legacy_probe115 as bloom  # noqa: E402
import rmp_map_pairs_115 as rmp  # noqa: E402


class BloomLogicUndefAf(unittest.TestCase):
    def make(self):
        return bloom.Machine(None)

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

    def test_sbb_unknown_carry_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.cf = None
        m.flags_sbb(0x10, 0, 32)
        self.assertIsNone(m.af)
        m.cf = True
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)


class RmpLogicUndefAf(unittest.TestCase):
    def make(self):
        return rmp.Machine(None)

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_logic_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.flags_logic(0, 32)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        m.flags_add(0xE, 1, 32)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 32)
        self.assertIs(m.af, True)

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


if __name__ == "__main__":
    unittest.main()
