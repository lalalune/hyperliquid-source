#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in vote-weight/bridge-event codecs (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): action_wire_vote_weight_writer_115 serializer
0x241cb90..0x241cfa8 has 4 xor/or/test hits (4080f501 xor bpl,1 at
0x241cba5, 4080cd82 or bpl,-0x7e at 0x241cbad), uint writer
0x25e9f10..0x25ea295 has test/xor (84d2 at 0x25e9f21, 31c9 xor ecx,ecx
at 0x25e9f48) and reserve helper 0x231e050..0x231e0de has 3 test/xor
hits; bridge_event_name_codec_115 visitors 0x28641d0..0x2864765 /
0x4445a30..0x4445fc5 have 4 test/xor hits each (4885f6 test rsi,rsi,
31d2 xor edx,edx) and str visitors 0x2864d00..0x2864e56 /
0x4446560..0x44466b6 have 3 xor/or hits each (3306 xor at 0x2864d23,
09c1 or at 0x2864d2d). No CVTDQ2PD (f30fe6/660fe6) in any of these
bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set
from the result and AF is architecturally undefined (Intel SDM). The
vote-weight Machine tracked ZF/CF/SF/OF/PF and the bridge-event
Machine ZF/CF/SF/OF, neither with AF at all, and neither initialised
AF nor poisoned it on the logic/test paths, so AF was missing/stale
as if defined. add/adc/sub/sbb/cmp and inc/dec define AF; a nonzero
shl/shr (AF undefined) poisons it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_vote_weight_writer_115 as vote  # noqa: E402
import bridge_event_name_codec_115 as bridge  # noqa: E402

ENTRY = 0x400000


class FakeImage:
    def __init__(self, code):
        self.code = code + b'\xcc' * 16
        self.cache = {}

    def read(self, addr, n):
        off = addr - ENTRY
        if off < 0 or off + n > len(self.code):
            raise vote.Reject("outside fake image")
        return self.code[off:off + n]


def run(mod, code, eax=0, cf=False):
    m = mod.Machine(FakeImage(code), {})
    m.regs[0] = eax
    m.cf = cf
    m.run(ENTRY)
    return m


ADD1 = b"\x83\xc0\x01"          # add eax,1
SUB1 = b"\x83\xe8\x01"          # sub eax,1
XOR = b"\x31\xc0"               # xor eax,eax
TEST = b"\x85\xc0"              # test eax,eax
INC = b"\xff\xc0"               # inc eax
ADC0 = b"\x83\xd0\x00"          # adc eax,0
SHL1 = b"\xc1\xe0\x01"          # shl eax,1
ROL1 = b"\xc1\xc0\x01"          # rol eax,1
ROL0 = b"\xc1\xc0\x00"          # rol eax,0
RET = b"\xc3"


class LogicUndefAfVoteBridge(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(vote.Machine(FakeImage(RET), {}).af, False)
        self.assertIs(bridge.Machine(FakeImage(RET), {}).af, False)

    def test_logic_test_poison_af(self):
        for mod in (vote, bridge):
            m = run(mod, ADD1 + XOR + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            m = run(mod, ADD1 + TEST + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)

    def test_add_sub_inc_define_af(self):
        for mod in (vote, bridge):
            self.assertIs(run(mod, ADD1 + RET, eax=0xF).af, True)
            self.assertIs(run(mod, ADD1 + RET, eax=0xE).af, False)
            self.assertIs(run(mod, SUB1 + RET, eax=0x10).af, True)
            self.assertIs(run(mod, SUB1 + RET, eax=0x11).af, False)
            self.assertIs(run(mod, INC + RET, eax=0xF).af, True)
            self.assertIs(run(mod, INC + RET, eax=0xE).af, False)

    def test_adc_undefined_carry_and_shl_poison(self):
        m = vote.Machine(FakeImage(ADC0 + RET), {})
        m.cf = None
        with self.assertRaises(vote.Reject):
            m.run(ENTRY)
        self.assertIsNone(m.af)
        self.assertIsNone(run(vote, ADD1 + SHL1 + RET, eax=0xF).af)

    def test_rol_poison_af_nonzero_count_only(self):
        # AF is undefined after a rotate with a nonzero masked count;
        # count 0 leaves flags untouched.
        self.assertIsNone(run(vote, ADD1 + ROL1 + RET, eax=0xF).af)
        self.assertIs(run(vote, ADD1 + ROL0 + RET, eax=0xF).af, True)


if __name__ == "__main__":
    unittest.main()
