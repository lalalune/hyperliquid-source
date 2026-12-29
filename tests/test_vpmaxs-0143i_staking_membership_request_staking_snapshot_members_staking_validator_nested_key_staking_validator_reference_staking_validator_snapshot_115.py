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


# {evex} vpmaxsb/vpmaxsw/vpmaxsd xmm1, xmm2, xmm3 (objdump-verified)
CASE_B = [0x62, 0xF2, 0x6D, 0x08, 0x3C, 0xCB]
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0xEE, 0xCB]
CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x3D, 0xCB]
# EVEX.W=1 is ignored for byte/word (native); dword W=1 is vpmaxsq
CASE_B_W1 = [0x62, 0xF2, 0xED, 0x08, 0x3C, 0xCB]
CASE_W_W1 = [0x62, 0xF1, 0xED, 0x08, 0xEE, 0xCB]
# vpmaxsb/vpmaxsw/vpmaxsd xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x52, 0x2D, 0x08, 0x3C, 0xDC]
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0xEE, 0xDC]
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x3D, 0xDC]
# vpmaxsb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF2, 0x6D, 0x08, 0x3C, 0x09]
MEM_B16 = [0x62, 0xF2, 0x6D, 0x08, 0x3C, 0x49, 0x01]
# vpmaxsw xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF1, 0x6D, 0x08, 0xEE, 0x49, 0xFF]
# vpmaxsd xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_D = [0x62, 0xB2, 0x6D, 0x08, 0x3D, 0x0C, 0x01]

# Native vectors (AVX512BW/F/VL execution): signed lanes
# incl. negatives and extremes, packed LE.
# bytes src1 127,-128,0,-1,50,-50,100,-100,1,-2,127,-128,64,-64,10,-10
# max src2 126,-127,1,0,49,-51,-100,100,-1,2,-128,127,-64,64,-10,10
# gives 127,-127,1,0,50,-50,100,100,1,2,127,127,64,64,10,10
SRC1_B = 0xF60AC040807FFE019C64CE32FF00807F
SRC2_B = 0x0AF640C07F8002FF649CCD310001817E
EXPECT_B = 0x0A0A40407F7F02016464CE320001817F
# words src1 32767,-32768,0,-1,1000,-1000,20000,-20000
# max src2 32766,-32767,1,0,999,-1001,-20000,20000
# gives 32767,-32767,1,0,1000,-1000,20000,20000
SRC1_W = 0xB1E04E20FC1803E8FFFF000080007FFF
SRC2_W = 0x4E20B1E0FC1703E70000000180017FFE
EXPECT_W = 0x4E204E20FC1803E80000000180017FFF
# dwords src1 2147483647,-2147483648,0,-1
# max src2 2147483646,-2147483647,1,0 gives 2147483647,-2147483647,1,0
SRC1_D = 0xFFFFFFFF00000000800000007FFFFFFF
SRC2_D = 0x0000000000000001800000017FFFFFFE
EXPECT_D = 0x0000000000000001800000017FFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmaxsb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmaxsw", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmaxsd", ("x", 1), ("x", 3), 2))
                # EVEX.W=1 accepted for byte/word, same instruction (native)
                for raw, op in ((CASE_B_W1, "vpmaxsb"), (CASE_W_W1, "vpmaxsw")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_B, "vpmaxsb"), (HIGH_W, "vpmaxsw"),
                                (HIGH_D, "vpmaxsd")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpmaxsw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_D)
                self.assertEqual((row.op, row.b),
                                 ("vpmaxsd", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # byte/word memory (native #UD), vpmaxsd
                # dword broadcast memory (native-valid,
                # unmodelled), z with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1 (native-valid
                # masked, unmodelled), EVEX.V'=0 (src1
                # xmm18+), EVEX.R'=0 (dest xmm17+),
                # EVEX.X=0 with mod=3 (src2 xmm19+), pp
                # none/F2/F3 and mismatched m-mmmm (0F for
                # 3C, 0F38 for EE, 0F3A; native #UD),
                # opcode 3B (vpminsb) and ED (different
                # instruction), dword W=1 (vpmaxsq),
                # legacy 66 prefix or REX before EVEX
                # (native #UD), and the VEX forms (valid
                # AVX, separate variants)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x3C, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xEE, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x3D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x3C, 0x09],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEE, 0x09],
                            [0x62, 0xF2, 0x6D, 0x18, 0x3D, 0x09],
                            [0x62, 0xF2, 0x6D, 0x18, 0x3D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x3C, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xEE, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x3C, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x3C, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x3C, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xEE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xEE, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x3B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xED, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x3D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x3C, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x3C, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x3C, 0xCB],
                            [0xC5, 0xE9, 0xEE, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmaxsb"):
                m = run(mod, CASE_B, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], SRC1_B)
                self.assertEqual(m.xmm[3], SRC2_B)
                m = run(mod, CASE_B_W1, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpmaxsw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
                m = run(mod, CASE_W_W1, {1: 0, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="vpmaxsd"):
                m = run(mod, CASE_D, {1: 0, 2: SRC1_D, 3: SRC2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 10: SRC1_B, 12: SRC2_B})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_W, {11: 0, 10: SRC1_W, 12: SRC2_W})
                self.assertEqual(m.xmm[11], EXPECT_W)
                m = run(mod, HIGH_D, {11: 0, 10: SRC1_D, 12: SRC2_D})
                self.assertEqual(m.xmm[11], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_B16, {1: 0, 2: SRC1_B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_W16, {1: 0, 2: SRC1_W}, {1: 0x1010},
                        {0x1000: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_D, {1: 0, 2: SRC1_D}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmaxsb xmm2, xmm2, xmm3; vpmaxsd xmm1(=src1), xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x3C, 0xD3],
                        {2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, CASE_D, {1: SRC1_D, 2: SRC1_D, 3: SRC2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)


if __name__ == "__main__":
    unittest.main()
