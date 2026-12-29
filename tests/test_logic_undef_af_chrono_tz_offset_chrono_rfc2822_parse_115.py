#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in chrono-tz-offset / -rfc2822-parse (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): chrono_tz_offset_115 TZ 0x1625210..0x1625544 has
4885d2 (test rdx,rdx) at 0x1625218, 83c820 (or eax,0x20) at
0x1625227 and 4509da (or r10,r11) at 0x1625297 (26 logic/test hits;
ZONE 0x1625790..0x1625cde has 35, incl. 31d2 xor edx,edx at
0x162579d); chrono_rfc2822_parse_115 P2822 0x161fa20..0x161ffb1 has
4885d2 (test rdx,rdx) at 0x161fa6a and 31f6 (xor esi,esi) at
0x161fb86 (22 hits). For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both interpreters subclass
bole_rate115.Machine, which tracks cf/zf/sf/of/pf but no AF at all,
and neither subclass initialised AF nor poisoned it on the
logic/test paths, so AF was missing/stale as if defined.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chrono_rfc2822_parse_115 as rfc  # noqa: E402
import chrono_tz_offset_115 as tz  # noqa: E402

MODULES = (tz, rfc)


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
