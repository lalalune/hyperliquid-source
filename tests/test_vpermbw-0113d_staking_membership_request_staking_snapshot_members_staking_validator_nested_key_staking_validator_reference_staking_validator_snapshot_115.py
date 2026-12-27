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


# {evex} vpermb/vpermw xmm1, xmm2, xmm3 (objdump-verified;
# EVEX.W=0 byte lanes, W=1 word lanes, opcode 8D, 0F38)
CASE_B = [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB]
CASE_W = [0x62, 0xF2, 0xED, 0x08, 0x8D, 0xCB]
# vpermb/vpermw xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x52, 0x2D, 0x08, 0x8D, 0xDC]
HIGH_W = [0x62, 0x52, 0xAD, 0x08, 0x8D, 0xDC]
# vpermb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x09]
MEM_B16 = [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x49, 0x01]
# vpermw xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF2, 0xED, 0x08, 0x8D, 0x49, 0xFF]
# vpermb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB2, 0x6D, 0x08, 0x8D, 0x0C, 0x01]

# Native vectors (AVX512VBMI/BW/VL execution): index lanes
# are masked to the lane count (byte & 0xF, word & 0x7).
# byte table lanes A0..AF; index 0,15,16,31,255,240,5,133,
# 8,9,10,11,12,13,14,17 selects A0,AF,A0,AF,AF,A0,A5,A5,
# A8,A9,AA,AB,AC,AD,AE,A1 (packed little-endian)
IDX_B = 0x110E0D0C0B0A09088505F0FF1F100F00
TAB_B = 0xAFAEADACABAAA9A8A7A6A5A4A3A2A1A0
EXPECT_B = 0xA1AEADACABAAA9A8A5A5A0AFAFA0AFA0
# word table 1111,2222,...,8888; index 0,7,8,15,FFFF,FFF0,
# 3,8005 selects 1111,8888,1111,8888,8888,1111,4444,6666
IDX_W = 0x80050003FFF0FFFF000F000800070000
TAB_W = 0x88887777666655554444333322221111
EXPECT_W = 0x66664444111188888888111188881111


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermw", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermb", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermw", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpermw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory (native #UD, no broadcast form),
                # z with aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (index xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (table xmm19+), pp none/F2/F3,
                # m-mmmm 0F/0F3A/00, opcodes 8C/8E,
                # reserved EVEX bits (P1 bit2=0, P0
                # bits) and a legacy 66 prefix or REX
                # before EVEX (all native #UD)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8D, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x8D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x8C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x8E, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermb"):
                m = run(mod, CASE_B, {1: 0, 2: IDX_B, 3: TAB_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], IDX_B)
                self.assertEqual(m.xmm[3], TAB_B)
            with self.subTest(mod=mod.__name__, op="vpermw"):
                m = run(mod, CASE_W, {1: 0, 2: IDX_W, 3: TAB_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 10: IDX_B, 12: TAB_B})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_W, {11: 0, 10: IDX_W, 12: TAB_W})
                self.assertEqual(m.xmm[11], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_B16, {1: 0, 2: IDX_B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: TAB_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_W16, {1: 0, 2: IDX_W}, {1: 0x1010},
                        {0x1000: TAB_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermb xmm2, xmm2, xmm3 (dest = index) and
                # vpermw xmm3, xmm2, xmm3 (dest = table)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xD3],
                        {2: IDX_B, 3: TAB_B})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x8D, 0xDB],
                        {2: IDX_W, 3: TAB_W})
                self.assertEqual(m.xmm[3], EXPECT_W)


if __name__ == "__main__":
    unittest.main()
