#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in hip3 disabled-state/subrecord tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): hip3_disabled_state_codec_115 bodies
0x2b95310..0x2b954e8 / 0x4446b40..0x4446d18 / 0x546a1a0..0x546a378
have 4 test/xor hits each (4885f6 test rsi,rsi, 31d2 xor edx,edx)
and 0x2b954f0..0x2b955b7 / 0x4446dd0..0x4446e97 have 7
(48330e xor, 4809cf or); hip3_subrecord_helpers_115 bodies
0x2202220..0x220254f have 11 and/or/xor/test hits (31c9 xor ecx,ecx,
4885c0 test rax,rax, 09d1 or ecx,edx) and 0x227e5c0..0x227e711
have 10 (84c0 test al,al). For AND/OR/XOR/TEST, OF and CF are
cleared, SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both Machines tracked ZF/CF (disabled-state
also SF/OF) but no AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale as if
defined. add/adc/sub/sbb/cmp and inc/dec define AF; adc/sbb with an
undefined carry poison AF and are rejected.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hip3_disabled_state_codec_115 as disabled  # noqa: E402
import hip3_subrecord_helpers_115 as subrecord  # noqa: E402

MODULES = (disabled, subrecord)


def ins(op, imm=0, size=4):
    return types.SimpleNamespace(op=op, size=size, ext="imm", rm=("reg", 0),
                                 reg=0, imm=imm, target=0, length=1)


def machine(mod):
    image = mod.Image.__new__(mod.Image)
    image.reloc = {}
    return mod.Machine(image, {})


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


class LogicUndefAfHip3DisabledStateSubrecord(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(machine(mod).af, False, mod.__name__)

    def test_logic_test_poison_af(self):
        for mod in MODULES:
            for op in ("xor", "and", "or", "test"):
                m = run_ops(mod, [ins("add", 1), ins(op, 0x0F)], eax=0xF)
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIs(m.cf, False, (mod.__name__, op))

    def test_add_sub_cmp_sbb_define_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("add", 1)], eax=0xE).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("add", 1)], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sub", 1)], eax=0x10).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("cmp", 1)], eax=0x11).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sbb", 0)], eax=0x10, cf=True).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("sbb", 0)], eax=0x10, cf=False).af, False, mod.__name__)
        # adc exists only in the disabled-state interpreter.
        self.assertIs(run_ops(disabled, [ins("adc", 0)], eax=0xF, cf=True).af, True)
        self.assertIs(run_ops(disabled, [ins("adc", 0)], eax=0xF, cf=False).af, False)

    def test_inc_dec_define_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xE).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("dec")], eax=0x10).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("dec")], eax=0x11).af, False, mod.__name__)

    def test_neg_defines_af(self):
        # NEG defines AF: set iff the low nibble of the operand is
        # nonzero (borrow from bit 4), clearing any poison/stale AF.
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("xor", 0), ins("neg")], eax=0x11).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("add", 1), ins("neg")], eax=0xF).af, False, mod.__name__)
            self.assertIs(run_ops(mod, [ins("neg")], eax=0).af, False, mod.__name__)

    def test_adc_sbb_unknown_carry_poison_af_and_reject(self):
        cases = [(disabled, "adc"), (disabled, "sbb"), (subrecord, "sbb")]
        for mod, op in cases:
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
