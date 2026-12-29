#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in exchange-freeze / weighted-fold (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): exchange_freeze_115 body 0x2d25620..0x2d275c3 has
31db (xor ebx,ebx) at 0x2d256a0, 84db (test bl,bl) at 0x2d256f7 and
4809c8 (or rax,rcx) at 0x2d257c6 (197 logic/test hits; the two
0x5a07ec0/0x5a08720 bodies likewise 34 each);
node115_weighted_fold_rust body 0x422e280..0x422e403 has 4531e4
(xor r12d,r12d) at 0x422e2e3 and 4885c9 (test rcx,rcx) at 0x422e302
(8 hits). For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are
set from the result and AF is architecturally undefined (Intel SDM).
Both interpreters subclass decimal_scaled_u64.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither subclass initialised AF
nor poisoned it on the logic/test paths, so AF was missing/stale as
if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import exchange_freeze_115 as exch  # noqa: E402
import node115_weighted_fold_rust as fold  # noqa: E402

# alu kinds: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp


def make(mod):
    if mod is exch:
        return mod.Machine(cpu.Image(exch.TARGET.read_bytes()))
    return mod.Machine(None, 1, 1)


MODULES = (exch, fold)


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
