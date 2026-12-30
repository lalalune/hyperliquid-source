#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re015 abstraction-kind/spot-mark tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re015_abstraction_kind_codec_115 bodies
0x23c65f0..0x23c6716 / 0x3bdd720..0x3bdd846 / 0x4d6b5d0..0x4d6b6f6 have
9 and/or/xor/test hits each (3306 xor, 6609c1 or) and
0x23c6720..0x23c685f / 0x3bdd5e0..0x3bdd71f have 16 (330e xor,
6609cf or); re015_spot_mark_codec_115 bodies
0x22e20d0..0x22e213e / 0x3d47cb0..0x3d47d1e / 0x535bee0..0x535bf4e
have 3 hits each (483306 xor, 4809c1 or) and serializers
0x22e3810..0x22e3a17 / 0x3d4d420..0x3d4d627 / 0x5361090..0x5361297
have 85c9 test ecx,ecx. For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both Machines tracked ZF/CF but no AF
at all, and neither initialised AF nor poisoned it on the logic/test
paths, so AF was missing/stale as if defined. add/adc/sub/sbb/cmp
and inc define AF; adc/sbb with an undefined carry poison AF
and are rejected.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_abstraction_kind_codec_115 as abstraction  # noqa: E402
import re015_spot_mark_codec_115 as spot  # noqa: E402

MODULES = (abstraction, spot)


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


class LogicUndefAfRe015AbstractionKindSpotMark(unittest.TestCase):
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

    def test_inc_defines_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xE).af, False, mod.__name__)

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
