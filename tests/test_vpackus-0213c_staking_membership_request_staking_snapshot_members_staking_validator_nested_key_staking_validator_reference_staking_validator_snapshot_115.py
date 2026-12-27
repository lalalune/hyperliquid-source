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


# vpackuswb/vpackusdw xmm1, xmm2, xmm3 (objdump-verified EVEX)
CASE_B = [0x62, 0xF1, 0x6D, 0x08, 0x67, 0xCB]
CASE_W = [0x62, 0xF2, 0x6D, 0x08, 0x2B, 0xCB]
# EVEX.W=1 ignored for 67 (native), #UD for 2B (below)
CASE_B_W1 = [0x62, 0xF1, 0xED, 0x08, 0x67, 0xCB]
# vpackuswb/vpackusdw xmm11, xmm10, xmm12 (high registers)
HIGH_B = [0x62, 0x51, 0x2D, 0x08, 0x67, 0xDC]
HIGH_W = [0x62, 0x52, 0x2D, 0x08, 0x2B, 0xDC]
# vpackuswb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_B = [0x62, 0xF1, 0x6D, 0x08, 0x67, 0x09]
MEM_B16 = [0x62, 0xF1, 0x6D, 0x08, 0x67, 0x49, 0x01]
# vpackusdw xmm1, xmm2, [rcx-16]
MEM_W16 = [0x62, 0xF2, 0x6D, 0x08, 0x2B, 0x49, 0xFF]
# vpackuswb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB1, 0x6D, 0x08, 0x67, 0x0C, 0x01]

# Native vectors (AVX512BW/VL): src1 lanes pack into the low
# half, src2 lanes into the high half, unsigned saturation.
# words src1 0,255,256,-1,1,127,128,-128 and
# src2 300,-300,254,255,256,-1,42,-42 pack to bytes
# 0,255,255,0,1,127,128,0, 255,0,254,255,255,0,42,0
SRC1_B = 0xFF800080007F0001FFFF010000FF0000
SRC2_B = 0xFFD6002AFFFF010000FF00FEFED4012C
EXPECT_B = 0x2A00FFFFFE00FF00807F0100FFFF00
# dwords src1 0,65535,65536,-1 and
# src2 100000,-100000,42,65534 pack to words
# 0,65535,65535,0, 65535,0,42,65534
SRC1_W = 0xFFFFFFFF000100000000FFFF00000000
SRC2_W = 0xFFFE0000002AFFFE7960000186A0
EXPECT_W = 0xFFFE002A0000FFFF0000FFFFFFFF0000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpackuswb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackusdw", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_B_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackuswb", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackuswb", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpackusdw", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_B)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_B16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpackusdw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # EVEX.W=1 with 2B, EVEX.b register and
                # 67-memory, z aaa=0, L'L=11, pp none/F2/F3,
                # mismatched m-mmmm (0F38/67, 0F/2B, 0F3A),
                # legacy 66/REX before EVEX (all native
                # #UD); EVEX.b 2B-memory broadcast, L'L=01/10,
                # writemask, z+aaa, V'/R'/X xmm16-31 forms,
                # VEX forms (native-valid, unmodelled);
                # opcodes 63/6B (VPACKSSWB/VPACKSSDW,
                # different instructions)
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0x67, 0x09],
                            [0x62, 0xF2, 0x6D, 0x18, 0x2B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x2B, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x2B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x2B, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x28, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x2B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x2B, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x6B, 0xCB],
                            [0xC5, 0xE9, 0x67, 0xCB],
                            [0xC4, 0xE2, 0x6D, 0x2B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpackuswb"):
                m = run(mod, CASE_B, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual(m.xmm[2], SRC1_B)
                self.assertEqual(m.xmm[3], SRC2_B)
                m = run(mod, CASE_B_W1, {1: 0, 2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpackusdw"):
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
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0x67, 0xD3],
                        {2: SRC1_B, 3: SRC2_B})
                self.assertEqual(m.xmm[2], EXPECT_B)
                m = run(mod, CASE_W, {1: SRC1_W, 2: SRC1_W, 3: SRC2_W})
                self.assertEqual(m.xmm[1], EXPECT_W)


if __name__ == "__main__":
    unittest.main()
