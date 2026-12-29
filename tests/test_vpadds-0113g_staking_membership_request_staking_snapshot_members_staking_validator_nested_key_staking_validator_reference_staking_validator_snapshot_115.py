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


# {evex} vpaddsb/vpaddsw xmm1, xmm2, xmm3 (objdump-verified)
CASE_B = [0x62, 0xF1, 0x6D, 0x08, 0xEC, 0xCB]
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0xED, 0xCB]
# EVEX.W=1 is ignored for these byte/word forms (native)
CASE_B_W1 = [0x62, 0xF1, 0xED, 0x08, 0xEC, 0xCB]
# vpaddsb/vpaddsw xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x51, 0x2D, 0x08, 0xEC, 0xDC]
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0xED, 0xDC]
# vpaddsb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF1, 0x6D, 0x08, 0xEC, 0x09]
MEM_B16 = [0x62, 0xF1, 0x6D, 0x08, 0xEC, 0x49, 0x01]
# vpaddsw xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF1, 0x6D, 0x08, 0xED, 0x49, 0xFF]
# vpaddsb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB1, 0x6D, 0x08, 0xEC, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): signed lanes with
# both saturation rails, packed little-endian.
# bytes src1 127,-128,100,-100,0,1,-1,50,-50,127,-128,10,-10,64,-64,0
# plus src2 1,-1,100,-100,0,-1,1,100,-100,127,-128,20,-20,64,-64,127
SRC1_B = 0xC040F60A807FCE32FF01009C64807F
SRC2_B = 0x7FC040EC14807F9C6401FF009C64FF01
EXPECT_B = 0x7F807FE21E807F807F000000807F807F
# words src1 32767,-32768,30000,-30000,0,1,-1,12345
# plus src2 1,-1,10000,-10000,0,-1,1,23456
SRC1_W = 0x3039FFFF000100008AD0753080007FFF
SRC2_W = 0x5BA00001FFFF0000D8F02710FFFF0001
EXPECT_W = 0x7FFF00000000000080007FFF80007FFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpaddsb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpaddsw", ("x", 1), ("x", 3), 2))
                # EVEX.W=1 accepted, same instruction (native)
                row = dec(mod, CASE_B_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpaddsb", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpaddsb", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpaddsw", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpaddsw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory (native #UD, no broadcast form),
                # z with aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), pp none/F2/F3 and
                # m-mmmm 0F38/0F3A (native #UD), opcode E7
                # (native #UD) and EB/EE (VPOR/VPMAXSW, different
                # instruction), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (valid AVX, separate variant)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xED, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEC, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xED, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xEC, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xEC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xED, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xEC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xED, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE7, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xEE, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xEC, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xEC, 0xCB],
                            [0xC5, 0xE9, 0xEC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpaddsb"):
                m = run(mod, CASE_B, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], SRC1_B)
                self.assertEqual(m.xmm[3], SRC2_B)
                # EVEX.W=1 form executes identically (native)
                m = run(mod, CASE_B_W1, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpaddsw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 10: SRC1_B, 12: SRC2_B})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_W, {11: 0, 10: SRC1_W, 12: SRC2_W})
                self.assertEqual(m.xmm[11], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_B16, {1: 0, 2: SRC1_B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_W16, {1: 0, 2: SRC1_W}, {1: 0x1010},
                        {0x1000: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpaddsb xmm2, xmm2, xmm3 and xmm3, xmm2, xmm3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xEC, 0xD3],
                        {2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xED, 0xCB],
                        {1: SRC1_W, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)


if __name__ == "__main__":
    unittest.main()
