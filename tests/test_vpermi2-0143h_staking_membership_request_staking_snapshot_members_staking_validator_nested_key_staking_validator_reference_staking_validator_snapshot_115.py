import pathlib
import struct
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


# {evex} vpermi2b/vpermi2w xmm1, xmm2, xmm3 (objdump-verified;
# EVEX.W=0 byte lanes, W=1 word lanes, opcode 75, 0F38;
# dest xmm1 holds the index, xmm2 is the first table,
# xmm3 the second table)
CASE_B = [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB]
CASE_W = [0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB]
# vpermi2b/vpermi2w xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x52, 0x2D, 0x08, 0x75, 0xDC]
HIGH_W = [0x62, 0x52, 0xAD, 0x08, 0x75, 0xDC]
# vpermi2b xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x09]
MEM_B16 = [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x49, 0x01]
# vpermi2w xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF2, 0xED, 0x08, 0x75, 0x49, 0xFF]
# vpermi2b xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB2, 0x6D, 0x08, 0x75, 0x0C, 0x01]

# Vectors: index low bits select the lane, the next bit
# (bit 4 byte, bit 3 word) selects the second table.
# byte tables A0..AF / B0..BF; index 0,15,16,31,255,224,5,
# 21,8,9,26,11,12,29,14,17 selects A0,AF,B0,BF,BF,A0,A5,
# B5,A8,A9,BA,AB,AC,BD,AE,B1 (packed little-endian)
IDX_B = 0x110E1D0C0B1A09081505E0FF1F100F00
TAB1_B = 0xAFAEADACABAAA9A8A7A6A5A4A3A2A1A0
TAB2_B = 0xBFBEBDBCBBBAB9B8B7B6B5B4B3B2B1B0
EXPECT_B = 0xB1AEBDACABBAA9A8B5A5A0BFBFB0AFA0
# word tables 1111..8888 / 9999,AAAA,BBBB,CCCC,DDDD,EEEE,
# FFFF,1234; index 0,7,8,15,FFFF,FFF0,3,800D selects 1111,
# 8888,9999,1234,1234,1111,4444,EEEE (native-verified)
IDX_W = 0x800D0003FFF0FFFF000F000800070000
TAB1_W = 0x88887777666655554444333322221111
TAB2_W = 0x1234FFFFEEEEDDDDCCCCBBBBAAAA9999
EXPECT_W = 0xEEEE4444111112341234999988881111


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermi2b", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2w", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2b", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2w", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpermi2w", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory (native #UD, no broadcast form),
                # z with aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (first table
                # xmm18+), EVEX.R'=0 (dest xmm17+),
                # EVEX.X=0 with mod=3 (second table
                # xmm19+), pp none/F2/F3, m-mmmm
                # 0F/0F3A/00, opcodes 74/76, reserved
                # EVEX bits (P1 bit2=0, P0 bits) and a
                # legacy 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x75, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x75, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x75, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x74, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x75, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x75, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermi2b"):
                m = run(mod, CASE_B, {1: IDX_B, 2: TAB1_B, 3: TAB2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], TAB1_B)
                self.assertEqual(m.xmm[3], TAB2_B)
            with self.subTest(mod=mod.__name__, op="vpermi2w"):
                m = run(mod, CASE_W, {1: IDX_W, 2: TAB1_W, 3: TAB2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: IDX_B, 10: TAB1_B, 12: TAB2_B})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_W, {11: IDX_W, 10: TAB1_W, 12: TAB2_W})
                self.assertEqual(m.xmm[11], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_B16, {1: IDX_B, 2: TAB1_B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: TAB2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_W16, {1: IDX_W, 2: TAB1_W}, {1: 0x1010},
                        {0x1000: TAB2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermi2b xmm2, xmm2, xmm3 (dest/index =
                # first table) and vpermi2w xmm3, xmm2, xmm3
                # (dest/index = second table)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xD3],
                        {2: IDX_B, 3: TAB2_B})
                self.assertEqual(m.xmm[2],
                                 0xB10EBD0C0BBA0908B5E000BFBFB01100)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x75, 0xDB],
                        {2: TAB1_W, 3: IDX_W})
                self.assertEqual(m.xmm[3],
                                 0xFFF044441111800D800D000088881111)


if __name__ == "__main__":
    unittest.main()
