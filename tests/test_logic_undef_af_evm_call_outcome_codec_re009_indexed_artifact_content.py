#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in evm-call-outcome/re009 codecs (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): evm_call_outcome_codec_115 serializer
0x5af5570..0x5af5af6 has xor/or hits (4080f501 xor bpl,1 at 0x5af55e9,
4080cd82 or bpl,-0x7e at 0x5af55f1), bytes visitor 0x2692850..0x2692a14
has 4 test/xor hits (4885f6 test rsi,rsi, 31d2 xor edx,edx) and str
visitor 0x2692a20..0x2692ac1 has 6 xor/or hits (3306 xor at 0x2692a67,
09c1 or at 0x2692a70); re009_indexed_artifact_content_115 ident
visitors 0x1500470..0x1500595 / 0x57c41a0..0x57c42c5 have 17 xor/or
hits each (48330e xor at 0x150049b, 4809cf or at 0x15004a8), seed
visitors 0x1590700..0x159082c / 0x4ee4e90..0x4ee4fbc have 4 test/xor
hits each and entry bodies 0x1506410..0x15064f0 / 0x57d3a40..0x57d3b20
have xor/test (4831c2, 4885c9). No CVTDQ2PD (f30fe6/660fe6) in any of
these bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are
set from the result and AF is architecturally undefined (Intel SDM).
Both Machines tracked ZF/CF/SF/OF with no AF at all, neither
initialising AF nor poisoning it on the logic/test paths, so AF was
missing/stale as if defined. add/adc/sub/sbb/cmp and inc/dec define
AF; a nonzero shl (AF undefined) poisons it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_call_outcome_codec_115 as evm  # noqa: E402
import re009_indexed_artifact_content_115 as re009  # noqa: E402

ENTRY = 0x400000


def fake_image(mod, code):
    class FakeImage(mod.Image):
        def __init__(self, code):
            self.code = code + b'\xcc' * 32
            self.cache = {}
            self.data = self.code
            self.secs = []

        def read(self, addr, n):
            off = addr - ENTRY
            if off < 0 or off + n > len(self.code):
                raise mod.Reject("outside fake image")
            return self.code[off:off + n]

    return FakeImage(code)


def run(mod, code, eax=0, cf=False):
    m = mod.Machine(fake_image(mod, code), {})
    m.regs[0] = eax
    m.cf = cf
    m.run(ENTRY)
    return m


ADD1 = b"\x83\xc0\x01"          # add eax,1
SUB1 = b"\x83\xe8\x01"          # sub eax,1
XOR = b"\x31\xc0"               # xor eax,eax
TEST = b"\x85\xc0"              # test eax,eax
INC = b"\xff\xc0"               # inc eax
ADC0 = b"\x10\xc0"               # adc al,al
SHL1 = b"\xc0\xe0\x01"          # shl al,1
RET = b"\xc3"


class LogicUndefAfEvmRe009(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(evm.Machine(fake_image(evm, RET), {}).af, False)
        self.assertIs(re009.Machine(fake_image(re009, RET), {}).af, False)

    def test_logic_test_poison_af(self):
        for mod in (evm, re009):
            m = run(mod, ADD1 + XOR + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            m = run(mod, ADD1 + TEST + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)

    def test_add_sub_inc_define_af(self):
        for mod in (evm, re009):
            self.assertIs(run(mod, ADD1 + RET, eax=0xF).af, True)
            self.assertIs(run(mod, ADD1 + RET, eax=0xE).af, False)
            self.assertIs(run(mod, SUB1 + RET, eax=0x10).af, True)
            self.assertIs(run(mod, SUB1 + RET, eax=0x11).af, False)
            self.assertIs(run(mod, INC + RET, eax=0xF).af, True)
            self.assertIs(run(mod, INC + RET, eax=0xE).af, False)

    def test_adc_undefined_carry_and_shl_poison(self):
        for mod in (evm, re009):
            m = mod.Machine(fake_image(mod, ADC0 + RET), {})
            m.cf = None
            with self.assertRaises(mod.Reject):
                m.run(ENTRY)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(run(mod, ADD1 + SHL1 + RET, eax=0xF).af)


if __name__ == "__main__":
    unittest.main()
