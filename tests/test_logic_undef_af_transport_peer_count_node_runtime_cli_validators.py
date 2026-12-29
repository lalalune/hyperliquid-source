#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in peer-count/cli-validators (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): transport_peer_count_115 count body
0x4fabf60..0x4fac30f has 27 and/or/xor/test hits (83e108 and ecx,8
at 0x4fabf7e, 08ca or dl,cl at 0x4fabf8b, 31f6 xor esi,esi at
0x4fabf92, 4885c0 test rax,rax at 0x4fabfc1) and next body
0x5135900..0x5135b24 has 14; node_runtime_cli_validators_115 u64
body 0x56544b0..0x56546c0 has 14 (4885c9 test rcx,rcx at
0x56544cc, 31ff xor edi,edi at 0x5654509), bool body
0x56547d0..0x5654913 has 11 and ipv4-reader body
0x167ccb0..0x167d082 has 35. For AND/OR/XOR/TEST, OF and CF are
cleared, SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). The peer-count Machine tracked c/z/s/o/p and
the validators Emu cf/zf/sf/of/pf, neither with AF at all, and
neither initialised AF nor poisoned it on the logic/test paths, so
AF was missing/stale as if defined. add/adc/sub/sbb/cmp, neg and
inc/dec define AF; shifts/rotates, mul/imul and div/idiv (AF
undefined) poison it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node_runtime_cli_validators_115 as validators  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402


def make_peer():
    m = peer.Machine(None, None)
    m.fresh()
    return m


def make_val():
    return validators.Emu(None)


class LogicUndefAfPeerValidators(unittest.TestCase):
    def test_af_initialised(self):
        self.assertEqual(make_peer().f["a"], 0)
        self.assertEqual(make_val().af, 0)

    def test_logic_test_poison_af(self):
        m = make_peer()
        m.alu("add", 0xF, 1, 4)
        self.assertEqual(m.f["a"], 1)
        for op in ("xor", "and", "or", "test"):
            m.alu(op, 0xFF, 0x0F, 4)
            self.assertIsNone(m.f["a"], op)
            self.assertEqual(m.f["c"], 0, op)
            self.assertEqual(m.f["o"], 0, op)
        e = make_val()
        e.alu(0, 0xF, 1, 4)  # add
        self.assertEqual(e.af, 1)
        for op in (6, 4, 1):  # xor, and/test, or
            e.alu(op, 0xFF, 0x0F, 4)
            self.assertIsNone(e.af, op)
            self.assertEqual(e.cf, 0, op)
            self.assertEqual(e.of, 0, op)

    def test_add_sub_cmp_define_af(self):
        m = make_peer()
        m.alu("add", 0xE, 1, 4)
        self.assertEqual(m.f["a"], 0)
        m.alu("sub", 0x10, 1, 4)
        self.assertEqual(m.f["a"], 1)
        m.alu("cmp", 0x11, 1, 4)
        self.assertEqual(m.f["a"], 0)
        e = make_val()
        e.alu(0, 0xE, 1, 4)
        self.assertEqual(e.af, 0)
        e.alu(5, 0x10, 1, 4)  # sub
        self.assertEqual(e.af, 1)
        e.alu(7, 0x11, 1, 4)  # cmp
        self.assertEqual(e.af, 0)

    def test_adc_sbb_carry_in_define_af(self):
        m = make_peer()
        m.f["c"] = 1
        m.alu("adc", 0xF, 0, 4)
        self.assertEqual(m.f["a"], 1)
        m.f["c"] = 0
        m.alu("adc", 0xF, 0, 4)
        self.assertEqual(m.f["a"], 0)
        m.f["c"] = 1
        m.alu("sbb", 0x10, 0, 4)
        self.assertEqual(m.f["a"], 1)
        m.f["c"] = 0
        m.alu("sbb", 0x10, 0, 4)
        self.assertEqual(m.f["a"], 0)
        e = make_val()
        e.cf = 1
        e.alu(2, 0xF, 0, 4)  # adc
        self.assertEqual(e.af, 1)
        e.cf = 0
        e.alu(2, 0xF, 0, 4)
        self.assertEqual(e.af, 0)
        e.cf = 1
        e.alu(3, 0x10, 0, 4)  # sbb
        self.assertEqual(e.af, 1)
        e.cf = 0
        e.alu(3, 0x10, 0, 4)
        self.assertEqual(e.af, 0)

    def test_adc_sbb_unknown_carry_poison_af(self):
        for op in ("adc", "sbb"):
            m = make_peer()
            m.f["c"] = None
            with self.assertRaises(peer.Fault, msg=op):
                m.alu(op, 0xF, 0, 4)
            self.assertIsNone(m.f["a"], op)
        for op in (2, 3):  # adc, sbb
            e = make_val()
            e.cf = None
            with self.assertRaises(validators.Unsupported, msg=str(op)):
                e.alu(op, 0xF, 0, 4)
            self.assertIsNone(e.af, op)


if __name__ == "__main__":
    unittest.main()
