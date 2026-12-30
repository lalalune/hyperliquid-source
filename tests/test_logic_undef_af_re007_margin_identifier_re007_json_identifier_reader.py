#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re007 margin/json identifier tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re007_margin_identifier_115 bodies
0x1fa4630..0x1fa4a1a / 0x3945390..0x394577a / 0x567f110..0x567f4fa
have 25 test/xor/or hits each (85c0 test eax,eax at 0x1fa467f,
09c1 or ecx,eax at 0x1fa472f) and 0x1fac540..0x1fac8a9 /
0x394a4e0..0x394a849 have 28 each; re007_json_identifier_reader_115
bodies 0x1e201f0..0x1e20368 / 0x3fba8b0..0x3fbaa28 have 11 each
(4885c0 test rax,rax at 0x1e2026e, 09d7 or edi,edx at 0x1e202ca)
and 0x1def7c0..0x1def9a7 / 0x3f7fe90..0x3f80077 have 12 each.
No CVTDQ2PD (f30fe6/660fe6) in any of these bodies. For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
Machines tracked ZF/CF/SF/OF with no AF at all, so AF was
missing/stale as if defined. add/adc/sub/sbb/cmp and inc/dec
define AF (including carry-in); bt (AF undefined) poisons it too;
neg defines AF as the 0-a bit-3 borrow.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re007_json_identifier_reader_115 as jsonr  # noqa: E402
import re007_margin_identifier_115 as margin  # noqa: E402

ENTRY = 0x400000


def fake_image(mod, code):
    base = getattr(mod, "PatchedImage", None) or mod.Image

    class FakeImage(base):
        def __init__(self, code):
            self.code = code + b'\xcc' * 32
            self.cache = {}
            self.icache = {}
            self.data = self.code
            self.secs = []
            self.patches = {}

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
OR = b"\x09\xc0"                # or eax,eax
AND = b"\x83\xe0\xff"          # and eax,-1
TEST = b"\x85\xc0"              # test eax,eax
INC = b"\xff\xc0"               # inc eax
DEC = b"\xff\xc8"               # dec eax
ADC0 = b"\x83\xd0\x00"          # adc eax,0
SBB0 = b"\x83\xd8\x00"          # sbb eax,0
NEG = b"\xf7\xd8"               # neg eax
RET = b"\xc3"
MODS = (margin, jsonr)


class LogicUndefAfRe007(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODS:
            self.assertIs(mod.Machine(fake_image(mod, RET), {}).af, False)

    def test_logic_test_poison_af(self):
        for mod in MODS:
            for logic in (XOR, OR, AND, TEST):
                m = run(mod, ADD1 + logic + RET, eax=0xF)
                self.assertIsNone(m.af, (mod.__name__, logic.hex()))
                self.assertIs(m.cf, False, mod.__name__)

    def test_add_sub_inc_dec_define_af(self):
        for mod in MODS:
            self.assertIs(run(mod, ADD1 + RET, eax=0xF).af, True)
            self.assertIs(run(mod, ADD1 + RET, eax=0xE).af, False)
            self.assertIs(run(mod, SUB1 + RET, eax=0x10).af, True)
            self.assertIs(run(mod, SUB1 + RET, eax=0x11).af, False)
            self.assertIs(run(mod, INC + RET, eax=0xF).af, True)
            self.assertIs(run(mod, INC + RET, eax=0xE).af, False)
            self.assertIs(run(mod, DEC + RET, eax=0x10).af, True)
            self.assertIs(run(mod, DEC + RET, eax=0x11).af, False)

    def test_margin_undefined_carry_rejected(self):
        for code in (ADC0, SBB0):
            m = margin.Machine(fake_image(margin, code + RET), {})
            m.cf = None
            with self.assertRaises(margin.Reject):
                m.run(ENTRY)
            self.assertIsNone(m.af)
        # adc/sbb with a defined carry define AF including carry-in
        self.assertIs(run(margin, ADC0 + RET, eax=0xF, cf=True).af, True)
        self.assertIs(run(margin, SBB0 + RET, eax=0x10, cf=True).af, True)

    def test_json_neg_defines_af(self):
        self.assertIs(run(jsonr, NEG + RET, eax=0x11).af, True)
        self.assertIs(run(jsonr, NEG + RET, eax=0x10).af, False)


if __name__ == "__main__":
    unittest.main()
