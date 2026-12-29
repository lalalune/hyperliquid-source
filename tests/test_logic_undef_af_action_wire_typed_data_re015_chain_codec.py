#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in action-wire-typed-data/re015-chain-codec (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): the typed-data builders (41 bodies, e.g.
0x3bca050..0x3bca2cc) each have 4885c0 (test rax,rax) and 31d2
(xor edx,edx), and the chain-codec visitors (e.g.
0x14be010..0x14be0a6) have 3306/83f16c/09c1 (xor/or). For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters tracked zf/sf/cf (typed-data) resp. zf/cf (chain) but
no AF at all, and neither initialised AF nor poisoned it on the
logic/test paths, so AF was missing/stale as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_typed_data_115 as typed  # noqa: E402
import re015_chain_codec_115 as chain  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base = code, base

    def read(self, addr, n):
        off = addr - self.base
        return (self.code[off:off + n] + b"\xcc" * n)[:n]


class TypedDataLogicUndefAf(unittest.TestCase):
    def test_af_initialised_and_logic_poison(self):
        m = typed.Machine(None, 0)
        self.assertEqual(m.af, 0)
        for op in ("and", "or", "xor"):
            m.alu("add", 0xF, 1, 4)
            self.assertEqual(m.af, 1)
            m.alu(op, 0xFF, 0x0F, 4)
            self.assertIsNone(m.af, op)

    def test_add_sub_cmp_define_af(self):
        m = typed.Machine(None, 0)
        m.alu("add", 0xE, 1, 4)
        self.assertEqual(m.af, 0)
        m.alu("cmp", 0x10, 1, 4)
        self.assertEqual(m.af, 1)
        m.alu("sub", 0x11, 1, 4)
        self.assertEqual(m.af, 0)

    def test_test_instruction_poisons_af(self):
        m = typed.Machine(FakeImage(bytes.fromhex("85c0")), 0)  # test eax,eax
        m.af = 1
        m.step(0x1000)
        self.assertIsNone(m.af)


class ChainCodecLogicUndefAf(unittest.TestCase):
    def run_code(self, hexcode, eax=0, af=True):
        m = chain.Machine(FakeImage(bytes.fromhex(hexcode + "c3")), {})
        m.regs[0] = eax
        m.af = af
        m.run(0x1000)
        return m

    def test_af_initialised(self):
        self.assertIs(chain.Machine(None, {}).af, False)

    def test_logic_and_test_poison_af(self):
        self.assertIsNone(self.run_code("31c0").af)   # xor eax,eax
        self.assertIsNone(self.run_code("09c0").af)   # or eax,eax
        self.assertIsNone(self.run_code("83e00f").af)  # and eax,0xf
        self.assertIsNone(self.run_code("85c0").af)   # test eax,eax

    def test_add_cmp_inc_define_af(self):
        self.assertIs(self.run_code("83c001", eax=0xF, af=False).af, True)   # add eax,1
        self.assertIs(self.run_code("83c001", eax=0xE, af=True).af, False)
        self.assertIs(self.run_code("83f801", eax=0x10, af=False).af, True)  # cmp eax,1
        self.assertIs(self.run_code("ffc0", eax=0xF, af=False).af, True)     # inc eax


if __name__ == "__main__":
    unittest.main()
