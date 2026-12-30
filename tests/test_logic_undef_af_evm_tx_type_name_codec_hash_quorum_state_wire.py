#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in evm-tx-type / hash-quorum tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): evm_tx_type_name_codec_115 visitors
0x22dc290..0x22dc345 / 0x44458a0..0x4445955 / 0x5ae3fc0..0x5ae4075
have 15 and/or/xor/test hits each (3306 xor, 09c1 or), result
visitors 0x22dde20..0x22ddeeb / 0x4445960..0x4445a2b have 20, bytes
visitors have 4 (4885db/4885f6 test, 31d2 xor) and envelopes 2;
hash_quorum_state_wire_115 JSON bodies 0x275ef30..0x275f127 /
0x275f360..0x275f557 have 9 test hits each (4885c0 test rax,rax) and
0x5af9660..0x5af988d has 11. For AND/OR/XOR/TEST, OF and CF are
cleared, SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both Machines tracked ZF/CF(/SF/OF) but no AF
at all, and neither initialised AF nor poisoned it on the logic/test
paths, so AF was missing/stale as if defined. add/adc/sub/sbb/cmp and
inc/dec define AF; adc/sbb with an undefined carry poison AF and are
rejected; shl (AF undefined) poisons it.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_tx_type_name_codec_115 as evm  # noqa: E402
import hash_quorum_state_wire_115 as hq  # noqa: E402

MODULES = (evm, hq)


def ins(op, imm=0, size=4):
    return types.SimpleNamespace(op=op, size=size, ext="imm", rm=("reg", 0),
                                 reg=0, imm=imm, target=0, length=1)


def run_ops(mod, ops, eax=0, cf=None):
    m = mod.Machine(None, {})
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


class LogicUndefAfEvmTxTypeHashQuorum(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None, {}).af, False, mod.__name__)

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

    def test_inc_dec_shl_af(self):
        for mod in MODULES:
            self.assertIs(run_ops(mod, [ins("inc")], eax=0xF).af, True, mod.__name__)
            self.assertIs(run_ops(mod, [ins("dec")], eax=0x10).af, True, mod.__name__)
            self.assertIsNone(run_ops(mod, [ins("shl", 1)], eax=0xF).af, mod.__name__)

    def test_sbb_unknown_carry_poison_af_and_reject(self):
        for mod in MODULES:
            m = mod.Machine(None, {})
            m.regs[0] = 0x10
            m.cf = None
            seq = {0: ins("sbb", 0), 1: ins("ret")}
            orig = mod.decode
            mod.decode = lambda image, pc: seq[pc]
            try:
                with self.assertRaises(mod.Reject, msg=mod.__name__):
                    m.run(0)
            finally:
                mod.decode = orig
            self.assertIsNone(m.af, mod.__name__)


if __name__ == "__main__":
    unittest.main()
