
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


# {evex} vpmovsxbw/vpmovsxbd/vpmovsxbq xmm1, xmm3 (objdump-verified)
CASE_BW = [0x62, 0xF2, 0x7D, 0x08, 0x20, 0xCB]
CASE_BD = [0x62, 0xF2, 0x7D, 0x08, 0x21, 0xCB]
CASE_BQ = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0xCB]
# EVEX.W=1 is ignored for all three (native, identical result)
CASE_BW_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x20, 0xCB]
CASE_BD_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x21, 0xCB]
CASE_BQ_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x22, 0xCB]
# vpmovsxbw/vpmovsxbd/vpmovsxbq xmm11, xmm12 (high registers)
HIGH_BW = [0x62, 0x52, 0x7D, 0x08, 0x20, 0xDC]
HIGH_BD = [0x62, 0x52, 0x7D, 0x08, 0x21, 0xDC]
HIGH_BQ = [0x62, 0x52, 0x7D, 0x08, 0x22, 0xDC]
# vpmovsxbw xmm1, [rcx] / [rcx+8] (mem64, disp8 scaled by 8) / [rcx-8]
MEM_BW = [0x62, 0xF2, 0x7D, 0x08, 0x20, 0x09]
MEM_BW8 = [0x62, 0xF2, 0x7D, 0x08, 0x20, 0x49, 0x01]
MEM_BW_M8 = [0x62, 0xF2, 0x7D, 0x08, 0x20, 0x49, 0xFF]
# vpmovsxbd xmm1, [rcx+16] (mem32, disp8=4 scaled by 4)
MEM_BD16 = [0x62, 0xF2, 0x7D, 0x08, 0x21, 0x49, 0x04]
# vpmovsxbq xmm1, [rcx+16] (mem16, disp8=8 scaled by 2)
MEM_BQ16 = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0x49, 0x08]
# vpmovsxbd xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_BD = [0x62, 0xB2, 0x7D, 0x08, 0x21, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): source bytes
# 7f 80 00 ff 01 fe 40 c0 (low to high), garbage above
# the bytes each form reads.
SRC = 0x1122334455667788C040FE01FF00807F
# 8 bytes sign-extended to words 007f ff80 0000 ffff 0001 fffe 0040 ffc0
EXPECT_BW = 0xFFC00040FFFE0001FFFF0000FF80007F
# 4 bytes sign-extended to dwords 0000007f ffffff80 00000000 ffffffff
EXPECT_BD = 0xFFFFFFFF00000000FFFFFF800000007F
# 2 bytes sign-extended to qwords 000000000000007f ffffffffffffff80
EXPECT_BQ = 0xFFFFFFFFFFFFFF80000000000000007F


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_BW)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmovsxbw", ("x", 1), ("x", 3), None, 6, 8))
                row = dec(mod, CASE_BD)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vpmovsxbd", ("x", 1), ("x", 3), None, 4))
                row = dec(mod, CASE_BQ)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vpmovsxbq", ("x", 1), ("x", 3), None, 2))
                # EVEX.W=1 accepted for all three, same instruction (native)
                for raw, op in ((CASE_BW_W1, "vpmovsxbw"),
                                (CASE_BD_W1, "vpmovsxbd"),
                                (CASE_BQ_W1, "vpmovsxbq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), None))
                for raw, op in ((HIGH_BW, "vpmovsxbw"), (HIGH_BD, "vpmovsxbd"),
                                (HIGH_BQ, "vpmovsxbq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), None))
                row = dec(mod, MEM_BW)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), None))
                row = dec(mod, MEM_BW8)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                row = dec(mod, MEM_BW_M8)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, MEM_BD16)
                self.assertEqual((row.op, row.b),
                                 ("vpmovsxbd", ("m", 1, None, 1, 16, False)))
                row = dec(mod, MEM_BQ16)
                self.assertEqual((row.op, row.b),
                                 ("vpmovsxbq", ("m", 1, None, 1, 16, False)))
                row = dec(mod, SIB_BD)
                self.assertEqual((row.op, row.b),
                                 ("vpmovsxbd", ("m", 1, 8, 1, 0, False)))
                # EVEX.vvvv != 1111 and EVEX.V'=0 (native
                # #UD, no first source), L'L=01/10
                # (ymm/zmm, native-valid) and L'L=11
                # (native #UD), EVEX.b register and memory
                # (native #UD, no broadcast form), z with
                # aaa=0 (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked, unmodelled),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src xmm19+), pp none/F2 (native
                # #UD) and pp F3 (vpmovswb, different
                # instruction), m-mmmm 0F (native #UD) and
                # 0F3A (vpinsrb), opcode 23 (vpmovsxwd) and
                # 30 (vpmovzxbw), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (valid AVX, separate variant)
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x48, 0x21, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x22, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x20, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x21, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x22, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x09, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x89, 0x21, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x20, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x08, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x20, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x20, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x20, 0xCB, 0x00],
                            [0x62, 0xF2, 0x7D, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x30, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x20, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x20, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x20, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovsxbw"):
                m = run(mod, CASE_BW, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
                self.assertEqual(m.xmm[3], SRC)
                m = run(mod, CASE_BW_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
            with self.subTest(mod=mod.__name__, op="vpmovsxbd"):
                m = run(mod, CASE_BD, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BD)
                m = run(mod, CASE_BD_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BD)
            with self.subTest(mod=mod.__name__, op="vpmovsxbq"):
                m = run(mod, CASE_BQ, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BQ)
                m = run(mod, CASE_BQ_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BQ)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_BW, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_BW)
                m = run(mod, HIGH_BD, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_BD)
                m = run(mod, HIGH_BQ, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_BQ)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+8] disp8=1 scaled by 8, mem64 (native);
                # bytes above the 8 read are garbage
                m = run(mod, MEM_BW8, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1008: 0xA5A5A5A5A5A5A5A5C040FE01FF00807F})
                self.assertEqual(m.xmm[1], EXPECT_BW)
                # [rcx+16] disp8=4 scaled by 4, mem32 (native)
                m = run(mod, MEM_BD16, {1: 0}, {1: 0x1000},
                        {0x1010: 0xA5A5A5A5A5A5A5A5A5A5A5A5FF00807F})
                self.assertEqual(m.xmm[1], EXPECT_BD)
                # [rcx+16] disp8=8 scaled by 2, mem16 (native)
                m = run(mod, MEM_BQ16, {1: 0}, {1: 0x1000},
                        {0x1010: 0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5807F})
                self.assertEqual(m.xmm[1], EXPECT_BQ)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_BD, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: 0xA5A5A5A5A5A5A5A5A5A5A5A5FF00807F})
                self.assertEqual(m.xmm[1], EXPECT_BD)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovsxbw xmm3, xmm3 (dest aliases source)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x20, 0xDB], {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT_BW)


if __name__ == "__main__":
    unittest.main()
