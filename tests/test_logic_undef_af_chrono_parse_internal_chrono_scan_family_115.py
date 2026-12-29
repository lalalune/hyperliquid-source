#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in chrono-parse-internal / -scan-family (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): chrono_parse_internal_115 INTERNAL 0x1620be0..0x1621728
has 85c0 (test eax,eax) at 0x1620ca8, 31c9 (xor ecx,ecx) at 0x1620da7
and 83c820 (or eax,0x20) at 0x1620db9 (35 logic/test hits; TRIM
0x16288c0..0x1628a3e has 15 more); chrono_scan_family_115 NUMBER
0x161f900..0x161fa20 has 31d2 (xor edx,edx) at 0x161f91f and 4885d2
(test rdx,rdx) at 0x161f96d, MONTH 0x1624fb0..0x16250f3 has 83c820
(or eax,0x20) at 0x1624fe9, WEEKDAY 0x1625100..0x162520b has 13 hits.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters subclass bole_rate115.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither subclass initialised AF
nor poisoned it on the logic/test paths, so AF was missing/stale as
if defined.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chrono_parse_internal_115 as parse  # noqa: E402
import chrono_scan_family_115 as scan  # noqa: E402

MODULES = (parse, scan)


def row(op, a=("r", 0), b=("r", 1), width=8):
    return types.SimpleNamespace(op=op, a=a, b=b, width=width, next=0, va=0, cc=None, target=None)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_and_or_xor_test_poison_af(self):
        for mod in MODULES:
            for op in ("and", "or", "xor", "test"):
                m = mod.Machine(None)
                m.regs[0], m.regs[1] = 0xF0, 0x0F
                m.af = True
                m.cf = m.of = True
                m.step(row(op))
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIs(m.cf, False, (mod.__name__, op))
                self.assertIs(m.of, False, (mod.__name__, op))

    def test_add_cmp_define_af_after_logic(self):
        for mod in MODULES:
            m = mod.Machine(None)
            m.regs[0], m.regs[1] = 1, 15
            m.step(row("xor", b=("r", 0)))  # xor rax, rax
            self.assertIsNone(m.af, mod.__name__)
            m.regs[0] = 1
            m.step(row("add"))  # 1 + 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m.regs[0], m.regs[1] = 0x10, 1
            m.step(row("cmp"))  # nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m.regs[0] = 0x11
            m.step(row("cmp"))  # no borrow
            self.assertIs(m.af, False, mod.__name__)
            m.cf = True
            m.regs[0], m.regs[1] = 0, 15
            m.step(row("adc"))  # carry-in: nibble carry
            self.assertIs(m.af, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
