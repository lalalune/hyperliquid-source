#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in prior-key-wrapper/gov-vote-codec (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): each prior-key wrapper clone (e.g. 0x2c05370..0x2c057af)
has 11 hits (4d85ed test, 31d2 xor edx,edx, a801 test al,1) and the
gov-vote visitors (e.g. 0x23c18b0..0x23c1926) have xor/or/test hits.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both Machines
tracked other flags but no AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_prior_key_wrapper_115 as prior  # noqa: E402
import action_wire_gov_vote_codec_115 as gov  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base, self.cache = code, base, {}

    def read(self, addr, n):
        off = addr - self.base
        return (self.code[off:off + n] + b"\xcc" * n)[:n]


class PriorKeyLogicUndefAf(unittest.TestCase):
    def test_af_initialised_and_logic_poison(self):
        m = prior.Machine(None, {})
        self.assertEqual(m.f["a"], 0)
        for op in ("and", "or", "xor", "test"):
            m.arith("add", 0xF, 1, 4)
            self.assertEqual(m.f["a"], 1)
            m.arith(op, 0xFF, 0x0F, 4)
            self.assertIsNone(m.f["a"], op)

    def test_add_sub_cmp_define_af(self):
        m = prior.Machine(None, {})
        m.arith("add", 0xE, 1, 4)
        self.assertEqual(m.f["a"], 0)
        m.arith("cmp", 0x10, 1, 4)
        self.assertEqual(m.f["a"], 1)
        m.arith("sub", 0x11, 1, 4)
        self.assertEqual(m.f["a"], 0)


class GovVoteLogicUndefAf(unittest.TestCase):
    def run_code(self, hexcode, eax=0, af=True):
        m = gov.Machine(FakeImage(bytes.fromhex(hexcode + "c3")), {})
        m.regs[0] = eax
        m.af = af
        m.run(0x1000)
        return m

    def test_af_initialised(self):
        self.assertIs(gov.Machine(None, {}).af, False)

    def test_logic_and_test_poison_af(self):
        self.assertIsNone(self.run_code("31c0").af)    # xor eax,eax
        self.assertIsNone(self.run_code("09c0").af)    # or eax,eax
        self.assertIsNone(self.run_code("83e00f").af)  # and eax,0xf
        self.assertIsNone(self.run_code("85c0").af)    # test eax,eax

    def test_add_cmp_inc_dec_define_af(self):
        self.assertIs(self.run_code("83c001", eax=0xF, af=False).af, True)
        self.assertIs(self.run_code("83c001", eax=0xE, af=True).af, False)
        self.assertIs(self.run_code("83f801", eax=0x10, af=False).af, True)
        self.assertIs(self.run_code("ffc0", eax=0xF, af=False).af, True)   # inc
        self.assertIs(self.run_code("ffc8", eax=0x10, af=False).af, True)  # dec
        self.assertIs(self.run_code("ffc8", eax=0x11, af=True).af, False)


if __name__ == "__main__":
    unittest.main()
