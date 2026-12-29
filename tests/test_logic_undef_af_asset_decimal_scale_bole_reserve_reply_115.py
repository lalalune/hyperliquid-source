#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in asset-decimal-scale / bole-reserve-reply (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): asset_decimal_scale_115 POW 0x3c4b280..0x3c4b30c has
f6c101 (test cl,1) at 0x3c4b294 and 83e6fe (and esi,-2) at 0x3c4b2ae
(9 hits; FLOOR/MULFLOOR/ENTRY/CEIL/ROUNDED have 12/16/11/13/15 more,
incl. 31d2 xor edx,edx at 0x434f5bf and 4885f6 test rsi,rsi at
0x434f66a); bole_reserve_reply115 ENTRY 0x38e64b0..0x38e6d3f has
4885c0 (test rax,rax) at 0x38e6566 and 31d2 (xor edx,edx) at
0x38e66b2 (25 logic/test hits). For AND/OR/XOR/TEST, OF and CF are
cleared, SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). The asset tool ran the shared bole_rate115
Machine directly (cf/zf/sf/of/pf, no AF at all) and the reply
tool's ReplyMachine (x86_115 base) kept a stale boolean AF through
logic/test and add/sub alike, so AF was missing/stale as if defined.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import asset_decimal_scale_115 as asset  # noqa: E402
import bole_reserve_reply115 as reply  # noqa: E402

# On unpatched main the asset tool has no Machine subclass and runs
# base.Machine directly; fall back to it so the failure is substantive.
MACHINES = (getattr(asset, "Machine", asset.base.Machine), reply.ReplyMachine)


def row(op, a=("r", 0), b=("r", 1), width=8):
    return types.SimpleNamespace(op=op, a=a, b=b, width=width, next=0, va=0, cc=None, target=None)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for cls in MACHINES:
            self.assertIs(cls(None).af, False, cls.__module__)

    def test_and_or_xor_test_poison_af(self):
        for cls in MACHINES:
            for op in ("and", "or", "xor", "test"):
                m = cls(None)
                m.regs[0], m.regs[1] = 0xF0, 0x0F
                m.af = True
                m.cf = m.of = True
                m.step(row(op))
                self.assertIsNone(m.af, (cls.__module__, op))
                self.assertIs(m.cf, False, (cls.__module__, op))
                self.assertIs(m.of, False, (cls.__module__, op))

    def test_add_cmp_define_af_after_logic(self):
        for cls in MACHINES:
            m = cls(None)
            m.regs[0], m.regs[1] = 1, 15
            m.step(row("xor", b=("r", 0)))  # xor rax, rax
            self.assertIsNone(m.af, cls.__module__)
            m.regs[0] = 1
            m.step(row("add"))  # 1 + 15: nibble carry
            self.assertIs(m.af, True, cls.__module__)
            m.regs[0], m.regs[1] = 0x10, 1
            m.step(row("cmp"))  # nibble borrow
            self.assertIs(m.af, True, cls.__module__)
            m.regs[0] = 0x11
            m.step(row("cmp"))  # no borrow
            self.assertIs(m.af, False, cls.__module__)
            m.cf = True
            m.regs[0], m.regs[1] = 0, 15
            m.step(row("adc"))  # carry-in: nibble carry
            self.assertIs(m.af, True, cls.__module__)


if __name__ == "__main__":
    unittest.main()
