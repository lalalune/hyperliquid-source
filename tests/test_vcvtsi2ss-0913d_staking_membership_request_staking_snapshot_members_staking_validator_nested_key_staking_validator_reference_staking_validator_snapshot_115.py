import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcvtsi2ss xmm1, xmm2, ebx unmasked EVEX
# (EVEX.NDS.LIG.F3.0F.W0 2A /r, native-verified;
# aaa=0, vvvv = first source xmm2, r/m = GPR32)
CASE = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xCB]
# vcvtsi2ss xmm11, xmm12, r13d unmasked (high)
HIGH = [0x62, 0x51, 0x1E, 0x08, 0x2A, 0xDD]
# EVEX.X=0 with a GPR source: X only extends a
# SIB index, so this is the same ebx source
# (native-verified) and decodes identically
XREG = [0x62, 0xB1, 0x6E, 0x08, 0x2A, 0xCB]
# vcvtsi2ss xmm1, xmm2, [rcx] / [rcx+4] /
# [rcx-4] / [rcx+8] unmasked (mem32, disp8 x4)
MEM = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x09]
MEM4 = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x49, 0x01]
MEM_4 = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x49, 0xFF]
MEM8 = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x49, 0x02]
# vcvtsi2ss xmm1, xmm2, [rcx+r8] unmasked (SIB)
SIB = [0x62, 0xB1, 0x6E, 0x08, 0x2A, 0x0C, 0x01]

# Native vectors: dest bits 31:0 are the signed
# dword source converted to single (3 -> 3.0f),
# dest bits 127:32 are copied from the first
# source (0xbbbbbbbb low-adjacent dword kept,
# high qword 0x1122334455667788), old dest not
# preserved.  No writemask form exists: aaa != 0
# raised #UD natively.
SRC1 = 0x1122334455667788bbbbbbbbaaaaaaaa
EXPECT = 0x1122334455667788bbbbbbbb40400000
EXPECT_HIGH = 0x1122334455667788bbbbbbbbc0e00000
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
ALT = 0x08080808080808080909090909090909
# [rcx] over ALT reads signed dword 0x09090909
EXPECT_ALT = 0x1122334455667788bbbbbbbb4d109091
# (signed dword source, expected dest) native
# pairs: exact small values, round-to-nearest
# ties-to-even at 2^24 (16777217 down to even,
# 16777219 up to even, both signs), a sticky
# above-tie case, int32 extremes (INT_MAX
# rounds up to 2^31), and inexact quotients
SPECIALS = (
    (3, 0x1122334455667788bbbbbbbb40400000),
    (-2, 0x1122334455667788bbbbbbbbc0000000),
    (0, 0x1122334455667788bbbbbbbb00000000),
    (-1, 0x1122334455667788bbbbbbbbbf800000),
    (1, 0x1122334455667788bbbbbbbb3f800000),
    (16777217, 0x1122334455667788bbbbbbbb4b800000),
    (16777219, 0x1122334455667788bbbbbbbb4b800002),
    (16777218, 0x1122334455667788bbbbbbbb4b800001),
    (-16777217, 0x1122334455667788bbbbbbbbcb800000),
    (-16777219, 0x1122334455667788bbbbbbbbcb800002),
    (33554433, 0x1122334455667788bbbbbbbb4c000000),
    (2147483647, 0x1122334455667788bbbbbbbb4f000000),
    (-2147483648, 0x1122334455667788bbbbbbbbcf000000),
    (1000000007, 0x1122334455667788bbbbbbbb4e6e6b28),
    (-1000000007, 0x1122334455667788bbbbbbbbce6e6b28),
)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsi2ss", ("x", 1), ("r", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtsi2ss", ("x", 11), ("r", 13), 12))
                row = dec(mod, XREG)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtsi2ss", ("x", 1), ("r", 3), 2))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, MEM_4)
                self.assertEqual(row.b, ("m", 1, None, 1, -4, False))
                row = dec(mod, MEM8)
                self.assertEqual(row.b, ("m", 1, None, 1, 8, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (native-valid, L ignored)
                # and L'L=11 (native #UD), EVEX.b
                # register (native-valid) and memory
                # (native #UD), z with aaa=0 and any
                # writemask aaa != 0 (native #UD, no
                # masking form), EVEX.V'=0,
                # EVEX.R'=0 (xmm16-31), EVEX.W=1
                # (qword source, native-valid) and
                # pp 00/66 (native #UD) / F2
                # (vcvtsi2sd, native-valid), m-mmmm
                # 0F38/00/0F3A (native #UD), reserved
                # EVEX bits incl. EVEX.U=0, VEX and
                # legacy forms (native-valid,
                # separate variants), and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6E, 0x28, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x48, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x68, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x18, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x18, 0x2A, 0x09],
                            [0x62, 0xF1, 0x6E, 0x88, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x09, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x89, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x00, 0x2A, 0xCB],
                            [0x62, 0xE1, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF0, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x62, 0xF1, 0x6A, 0x08, 0x2A, 0xCB],
                            [0xC5, 0xEA, 0x2A, 0xCB],
                            [0xF3, 0x0F, 0x2A, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC1}, {3: 3})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC1)
                # flags preserved (preset all, re-step)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECT)
                for value, want in SPECIALS:
                    m = run(mod, CASE, {1: DEST, 2: SRC1},
                            {3: value & 0xFFFFFFFF})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC1},
                        {13: (-7) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[11], EXPECT_HIGH)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT})
                self.assertEqual(m.xmm[1], EXPECT_ALT)
                m = run(mod, MEM4, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT, 0x1004: 3})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_4, {1: DEST, 2: SRC1}, {1: 0x1004},
                        {0x1000: 3})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM8, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT, 0x1008: 3})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source (vvvv = xmm1):
                # upper bits come from the old dest,
                # which is the first source
                m = run(mod, [0x62, 0xF1, 0x76, 0x08, 0x2A, 0xCB],
                        {1: SRC1}, {3: 3})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()
