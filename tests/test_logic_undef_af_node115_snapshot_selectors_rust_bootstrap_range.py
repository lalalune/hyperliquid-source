#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in snapshot-selectors / bootstrap-range (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): node115_snapshot_selectors_rust main body
0x22b6490..0x22b6cc3 has 4d85e4 (test r12,r12) at 0x22b6586 and
31d2 (xor edx,edx) at 0x22b6886 (31 logic/test hits; wrapper body
0x273bb10..0x273bd19 likewise 8); bootstrap_range_115 executed range
0x5a88391..0x5a883c4 has 4084d6 (test sil,sil) at 0x5a883ab.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
interpreters subclass decimal_scaled_u64.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither subclass initialised AF
nor poisoned it on the logic/test paths, so AF was missing/stale as
if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import bootstrap_range_115 as boot  # noqa: E402
import node115_snapshot_selectors_rust as snap  # noqa: E402

# alu kinds: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp
IMAGE = cpu.Image(snap.TARGET.read_bytes())
MODULES = (snap, boot)


def make(mod):
    return mod.Machine(IMAGE)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(make(mod).af, False, mod.__name__)

    def test_and_or_xor_test_poison_af(self):
        for mod in MODULES:
            for kind in (1, 4, 6):  # or, and, xor
                m = make(mod)
                m.af = True
                m.alu(kind, 0xF0, 0x0F, 64)
                self.assertIsNone(m.af, (mod.__name__, kind))
                self.assertIs(m.flags[0], False, (mod.__name__, kind))  # CF
                self.assertIs(m.flags[3], False, (mod.__name__, kind))  # OF
            m = make(mod)
            m.af = True
            m.logic_flags(0xF0 & 0x0F, 64)  # test path
            self.assertIsNone(m.af, mod.__name__)
            m = make(mod)
            m.af = True
            m.alu(0, None, 1, 64)  # unknown operand
            self.assertIsNone(m.af, mod.__name__)

    def test_add_cmp_define_af_after_logic(self):
        for mod in MODULES:
            m = make(mod)
            m.alu(6, 5, 5, 64)  # xor
            self.assertIsNone(m.af, mod.__name__)
            m.alu(0, 1, 15, 64)  # add: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m.alu(7, 0x10, 1, 64)  # cmp: nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m.alu(7, 0x11, 1, 64)  # cmp: no borrow
            self.assertIs(m.af, False, mod.__name__)
            m.flags[0] = True
            m.alu(2, 0, 15, 64)  # adc carry-in: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m.flags[0] = True
            m.alu(3, 0x10, 0, 64)  # sbb carry-in: nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m.af = True
            m.flags[0] = None
            with self.assertRaises(Exception):  # adc unknown carry refused
                m.alu(2, 0, 15, 64)
            self.assertIsNone(m.af, mod.__name__)


if __name__ == "__main__":
    unittest.main()
