#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re006-tif/dex-kind-state codecs (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re006_tif_codec_115 visitor bodies
0x25ce8d0..0x25ceb05 and 0x4446ea0..0x44470e3 each have 4 test/xor
hits (4885f6 test rsi,rsi at 0x25ceac7, 31d2 xor edx,edx at
0x25cead3) and the str visitors 0x25ced60..0x25cee5f / 0x4447330..
0x444742f have 17 and/or/xor hits (48330e xor at 0x25ced79, 4809cf
or at 0x25ced8a); dex_kind_state_codec_115 serializer bodies
0x2bc2700..0x2bc2e34, 0x44f6f40..0x44f76ba and 0x549d760..0x549de94
have 3-4 xor/or/test hits (4080f501 xor bpl,1 at 0x2bc2789,
4080cd84 or bpl,-0x7c at 0x2bc2791, 4885ed test rbp,rbp at
0x44f7336). For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are
set from the result and AF is architecturally undefined (Intel SDM).
The re006 Machine tracked ZF/CF/SF/OF and the dex-kind Machine only
ZF/CF, neither with AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale as if
defined. add/adc/sub/sbb/cmp, inc/dec and xadd define AF; a nonzero
shl (AF undefined) poisons it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dex_kind_state_codec_115 as dex  # noqa: E402
import re006_tif_codec_115 as tif  # noqa: E402

ENTRY = 0x400000


class FakeImage:
    def __init__(self, code):
        self.code = code + b'\xcc' * 16
        self.cache = {}

    def read(self, addr, n):
        off = addr - ENTRY
        if off < 0 or off + n > len(self.code):
            raise tif.Reject("outside fake image")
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
RET = b"\xc3"


class LogicUndefAfTifDex(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(tif.Machine(FakeImage(RET), {}).af, False)
        self.assertIs(dex.Machine(FakeImage(RET), {}).af, False)

    def test_logic_test_poison_af(self):
        for mod in (tif, dex):
            m = run(mod, ADD1 + XOR + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            m = run(mod, ADD1 + TEST + RET, eax=0xF)
            self.assertIsNone(m.af, mod.__name__)

    def test_add_sub_inc_define_af(self):
        for mod in (tif, dex):
            self.assertIs(run(mod, ADD1 + RET, eax=0xF).af, True)
            self.assertIs(run(mod, ADD1 + RET, eax=0xE).af, False)
            self.assertIs(run(mod, SUB1 + RET, eax=0x10).af, True)
            self.assertIs(run(mod, SUB1 + RET, eax=0x11).af, False)
            self.assertIs(run(mod, INC + RET, eax=0xF).af, True)
            self.assertIs(run(mod, INC + RET, eax=0xE).af, False)

    def test_adc_undefined_carry_rejects(self):
        for mod in (tif, dex):
            m = mod.Machine(FakeImage(ADC0 + RET), {})
            m.cf = None
            with self.assertRaises(mod.Reject):
                m.run(ENTRY)
            self.assertIsNone(m.af, mod.__name__)


if __name__ == "__main__":
    unittest.main()
