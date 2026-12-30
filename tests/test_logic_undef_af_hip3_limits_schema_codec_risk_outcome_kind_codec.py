#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in hip3-limits-schema/risk-outcome-kind codecs (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): hip3_limits_schema_codec_115 state/limits/schema
entries 0x2bc0900..0x2bc0d26 / 0x2bc1190..0x2bc151e /
0x2bc17c0..0x2bc1bd5 have xor/or hits (4080f501 xor bpl,1 at
0x2bc091f, 4080cd85 or at 0x2bc0927, 4531c0 xor at 0x2bc193b);
risk_outcome_kind_codec_115 visitors 0x25d3a80..0x25d3c9c /
0x44647c0..0x44649dc / 0x54797f0..0x5479a0c have 4 test/xor hits
each (4885f6 test rsi,rsi, 31d2 xor edx,edx), str visitor
0x25d3ca0..0x25d3d42 has 3 xor/or hits (483306 xor, 4809c1 or) and
key/ident bodies 0x1debf40..0x1dec125 / 0x1e21040..0x1e211cd have
6/5 test/xor/or hits. No CVTDQ2PD (f30fe6/660fe6) in any of these
bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set
from the result and AF is architecturally undefined (Intel SDM).
hip3's Machine tracked ZF/CF and risk's ZF/CF/SF/OF, neither with AF
at all, so AF was missing/stale as if defined. add/adc/sub/sbb/cmp
and inc/dec define AF (including carry-in); a nonzero shl and bt
(AF undefined) poison it too; neg defines AF as the 0-a bit-3 borrow.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hip3_limits_schema_codec_115 as hip3  # noqa: E402
import risk_outcome_kind_codec_115 as risk  # noqa: E402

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
SBB0 = b"\x83\xd8\x00"          # sbb eax,0
SHL1 = b"\xc0\xe0\x01"          # shl al,1
RET = b"\xc3"


class LogicUndefAfHip3Risk(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(hip3.Machine(fake_image(hip3, RET), {}).af, False)
        self.assertIs(risk.Machine(fake_image(risk, RET), {}).af, False)

    def test_logic_test_poison_af(self):
        for mod in (hip3, risk):
            m = run(mod, ADD1 + XOR + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            m = run(mod, ADD1 + TEST + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)

    def test_add_sub_inc_define_af(self):
        for mod in (hip3, risk):
            self.assertIs(run(mod, ADD1 + RET, eax=0xF).af, True)
            self.assertIs(run(mod, ADD1 + RET, eax=0xE).af, False)
            self.assertIs(run(mod, SUB1 + RET, eax=0x10).af, True)
            self.assertIs(run(mod, SUB1 + RET, eax=0x11).af, False)
            self.assertIs(run(mod, INC + RET, eax=0xF).af, True)
            self.assertIs(run(mod, INC + RET, eax=0xE).af, False)

    def test_undefined_carry_and_shl_poison(self):
        m = risk.Machine(fake_image(risk, ADC0 + RET), {})
        m.cf = None
        with self.assertRaises(risk.Reject):
            m.run(ENTRY)
        self.assertIsNone(m.af)
        for mod in (hip3, risk):
            m = mod.Machine(fake_image(mod, SBB0 + RET), {})
            m.cf = None
            with self.assertRaises(mod.Reject):
                m.run(ENTRY)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIsNone(run(mod, ADD1 + SHL1 + RET, eax=0xF).af)


if __name__ == "__main__":
    unittest.main()
