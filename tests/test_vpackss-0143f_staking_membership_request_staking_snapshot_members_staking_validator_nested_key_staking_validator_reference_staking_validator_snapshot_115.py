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


# vpacksswb/vpackssdw xmm1, xmm2, xmm3 (objdump-verified EVEX)
CASE_B = [0x62, 0xF1, 0x6D, 0x08, 0x63, 0xCB]
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0x6B, 0xCB]
# EVEX.W=1 ignored for 63 (native), #UD for 6B (below)
CASE_B_W1 = [0x62, 0xF1, 0xED, 0x08, 0x63, 0xCB]
# vpacksswb/vpackssdw xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x51, 0x2D, 0x08, 0x63, 0xDC]
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0x6B, 0xDC]
# vpacksswb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF1, 0x6D, 0x08, 0x63, 0x09]
MEM_B16 = [0x62, 0xF1, 0x6D, 0x08, 0x63, 0x49, 0x01]
# vpackssdw xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF1, 0x6D, 0x08, 0x6B, 0x49, 0xFF]
# vpacksswb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB1, 0x6D, 0x08, 0x63, 0x0C, 0x01]

# Native vectors (AVX512BW/VL): src1 lanes pack into the low
# half, src2 lanes into the high half, signed saturation.
# words src1 127,-128,128,-129,0,1000,-1000,42 and
# src2 200,-200,50,-50,32767,-32768,10,-10 pack to bytes
# 127,-128,127,-128,0,127,-128,42, 127,-128,50,-50,127,-128,10,-10
SRC1_B = 0x2AFC1803E80000FF7F0080FF80007F
SRC2_B = 0xFFF6000A80007FFFFFCE0032FF3800C8
EXPECT_B = 0xF60A807FCE32807F2A807F00807F807F
# dwords src1 32767,-32768,32768,-32769 and
# src2 100000,-100000,0,12345 pack to words
# 32767,-32768,32767,-32768, 32767,-32768,0,12345
SRC1_W = 0xFFFF7FFF00008000FFFF800000007FFF
SRC2_W = 0x0000303900000000FFFE7960000186A0
EXPECT_W = 0x3039000080007FFF80007FFF80007FFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpacksswb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackssdw", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_B_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpacksswb", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpacksswb", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackssdw", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpackssdw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # EVEX.W=1 with 6B, EVEX.b register/memory,
                # z aaa=0, L'L=11, pp none/F2/F3, m-mmmm
                # 0F38/0F3A, legacy 66/REX before EVEX
                # (all native #UD); L'L=01/10, writemask,
                # z+aaa, V'/R'/X xmm16-31 forms, VEX form
                # (native-valid, unmodelled); opcode 62
                # (VPUNPCKLDQ, different instruction)
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x63, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x6B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x6B, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x28, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0x63, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x62, 0xCB],
                            [0xC5, 0xE9, 0x63, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpacksswb"):
                m = run(mod, CASE_B, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], SRC1_B)
                self.assertEqual(m.xmm[3], SRC2_B)
                m = run(mod, CASE_B_W1, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpackssdw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 10: SRC1_B, 12: SRC2_B})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_W, {11: 0, 10: SRC1_W, 12: SRC2_W})
                self.assertEqual(m.xmm[11], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_B16, {1: 0, 2: SRC1_B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_W16, {1: 0, 2: SRC1_W}, {1: 0x1010},
                        {0x1000: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0x63, 0xD3],
                        {2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, CASE_W, {1: SRC1_W, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)


if __name__ == "__main__":
    unittest.main()
