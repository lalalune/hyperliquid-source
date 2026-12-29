#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in state-export route/sibling-router (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): state_export_route115 copy 0x422ed40..0x422f024 has
493307 (xor r15,[rbx]) at 0x422ed7a, 4809c1 (or rcx,rax) at 0x422ed86,
31c0 (xor eax,eax) at 0x422ed8b and 4d85f6 (test r14,r14) at 0x422ed92
(22 hits; copies at 0x422f030 and 0x50dd6e0 likewise 22 each);
state_export_sibling_router_115 body A 0x422f320..0x422f662 has 493307
at 0x422f35d, 4809c1 at 0x422f369, 31db (xor ebx,ebx) at 0x422f36e and
4d85f6 at 0x422f375 (22 hits; bodies B 0x50ddcc0 and C 0x4773b90 also
22 each). For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set
from the result and AF is architecturally undefined (Intel SDM). Both
interpreters subclass decimal_scaled_u64.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither subclass initialised AF
nor poisoned it on the logic/test paths, so AF was missing/stale as if
defined. adc/sbb with an unknown carry-in must likewise poison AF
instead of leaving the previous value behind.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import state_export_route115 as route  # noqa: E402
import state_export_sibling_router_115 as sibling  # noqa: E402

# alu kinds: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp


def make(mod):
    if mod is route:
        binary = types.SimpleNamespace(image=None, inspect=lambda start: [])
        return mod.StubMachine(binary, 0x422ed40, "json", None)
    return mod.Rig(None, types.SimpleNamespace(mem={}), "A")


MODULES = (route, sibling)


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
            for kind in (2, 3):  # adc, sbb
                m = make(mod)
                m.af = True
                m.flags[0] = None  # unknown carry-in
                with self.assertRaises(Exception, msg=(mod.__name__, kind)):
                    m.alu(kind, 1, 1, 64)
                self.assertIsNone(m.af, (mod.__name__, kind))


if __name__ == "__main__":
    unittest.main()
