#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re007 borrow-lend/margin-mode tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re007_borrow_lend_codec_115 str visitors
0x2691150..0x2691202 / 0x3d44140..0x3d441f2 have 13 and/or/xor/test
hits each (330e xor, 09cf or), tagged visitors
0x2691210..0x26912ac / 0x2869450..0x28694d9 have 9, bytes visitors
have 4 (4885f6 test rsi,rsi, 31d2 xor edx,edx);
re007_margin_mode_codec_115 str visitors 0x2868990..0x2868a20 /
0x3bcf9e0..0x3bcfa70 / 0x59fdec0..0x59fdf50 have 9 hits each
(3306 xor, 09c1 or), bytes visitors have 4 and serializers have
85c9 test ecx,ecx. For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both Machines tracked ZF/CF/SF/OF but no AF
at all, and neither initialised AF nor poisoned it on the logic/test
paths, so AF was missing/stale as if defined. add/adc/sub/sbb/cmp
and inc/dec define AF; adc/sbb with an undefined carry poison AF
and are rejected.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re007_borrow_lend_codec_115 as borrow  # noqa: E402
import re007_margin_mode_codec_115 as margin  # noqa: E402

MODULES = (borrow, margin)


def ins(op, imm=0, size=4):
    return types.SimpleNamespace(op=op, size=size, ext="imm", rm=("reg", 0),
                                 reg=0, imm=imm, target=0, length=1)


def machine(mod):
    return mod.Machine(mod.Image.__new__(mod.Image), {})


def run_ops(mod, ops, eax=0, cf=None):
    m = machine(mod)
    m.regs[0] = eax
    if cf is not None:
        m.cf = cf
    seq = {i: o for i, o in enumerate(ops + [ins("ret")])}
    orig = mod.decode
    mod.decode = lambda image, pc: seq[pc]
    try:
        m.run(0)
    finally:
        mod.decode = orig
    return m


class LogicUndefAfRe007BorrowLendMarginMode(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(machine(mod).af, False, mod.__name__)

    def test_logic_test_poison_af(self):
        for mod in MODULES:
            for op in ("xor", "and", "or", "test"):
                m = run_ops(mod, [ins("add", 1), ins(op, 0x0F)], eax=0xF)
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIs(m.cf, False, (mod.__name__, op))

    def test_add_adc_sub_cmp_sbb_define_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("add", 1)], eax=0xE).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("add", 1)], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("adc", 0)], eax=0xF, cf=True).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("adc", 0)], eax=0xF, cf=False).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sub", 1)], eax=0x10).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("cmp", 1)], eax=0x11).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sbb", 0)], eax=0x10, cf=True).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sbb", 0)], eax=0x10, cf=False).af, False, mod.__name__)

    def test_inc_dec_define_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xE).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("dec")], eax=0x10).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("dec")], eax=0x11).af, False, mod.__name__)

    def test_adc_sbb_unknown_carry_poison_af_and_reject(self):
        for mod in MODULES:
            for op in ("adc", "sbb"):
                m = machine(mod)
                m.regs[0] = 0x10
                m.cf = None
                seq = {0: ins(op, 0), 1: ins("ret")}
                orig = mod.decode
                mod.decode = lambda image, pc: seq[pc]
                try:
                    with self.assertRaises(mod.Reject, msg=(mod.__name__, op)):
                        m.run(0)
                finally:
                    mod.decode = orig
                self.assertIsNone(m.af, (mod.__name__, op))


if __name__ == "__main__":
    unittest.main()
