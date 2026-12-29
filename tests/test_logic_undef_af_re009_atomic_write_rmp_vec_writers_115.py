#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re009-atomic-write / rmp-vec-writers (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re009_atomic_write_115 ENSURE 0x15020f0..0x15021c2 has
4885f6 (test rsi,rsi) at 0x15020fd and 31c0 (xor eax,eax) at 0x150210b
(6 hits; WRITE 0x15024a0..0x15026d1 has 16, incl. 31d2 xor edx,edx at
0x150250c); rmp_vec_writers_115 finish_grow 0x4787da0..0x4787e89 has
08c1 (or cl,al) at 0x4787dd0, 4531f6 (xor r14d,r14d) at 0x4787ddf and
4885f6 (test rsi,rsi) at 0x4787de7 (10 hits; reserve/marker/map_len/
uint/str have 3/8/2/3/6 more, incl. 80e21f and dl,0x1f at 0x477bda3
and 80caa0 or dl,0xa0 at 0x477bda6). For AND/OR/XOR/TEST, OF and CF
are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Both interpreters subclass
decimal_scaled_u64.Machine, which tracks cf/zf/sf/of/pf but no AF at
all, and neither subclass initialised AF nor poisoned it on the
logic/test paths, so AF was missing/stale as if defined.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re009_atomic_write_115 as re009  # noqa: E402
import rmp_vec_writers_115 as rmp  # noqa: E402

# alu kinds: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp


def make(mod):
    if mod is re009:
        return mod.Machine(None, {}, {})
    return mod.RMachine(types.SimpleNamespace(slots={}), None)


MODULES = (re009, rmp)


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

    def test_adc_sbb_unknown_carry_poison_af(self):
        for mod in MODULES:
            for kind in (2, 3):  # adc, sbb with unknown incoming carry
                m = make(mod)
                m.flags[0] = None
                m.af = True
                m.alu(kind, 0x0F, 0x00, 64)
                self.assertIsNone(m.af, (mod.__name__, kind))



if __name__ == "__main__":
    unittest.main()
