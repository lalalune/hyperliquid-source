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


# vpshldd xmm1, xmm2, xmm3, 4 (objdump-verified
# EVEX form; EVEX.128.66.0F3A.W0 71 /r ib)
CASE = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04]
# vpshldd xmm11, xmm10, xmm12, 31 (high registers)
HIGH = [0x62, 0x53, 0x2D, 0x08, 0x71, 0xDC, 0x1F]
# vpshldd xmm1, xmm2, [rcx], 0 / [rcx+16], 32 /
# [rcx-16], 255 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x09, 0x00]
MEM16 = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x49, 0x01, 0x20]
MEM_16 = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x49, 0xFF, 0xFF]
# vpshldd xmm1, xmm2, [rcx+r8], 7 (SIB index)
SIB = [0x62, 0xB3, 0x6D, 0x08, 0x71, 0x0C, 0x01, 0x07]

# Vectors (native-verified via _mm_shldi_epi32
# intrinsic and EVEX byte execution): src1 dwords
# 89abcdef/55555555/deadbeef/01020304 shifted
# left by imm8, low bits filled from fill dwords
# 80000001/0f0f0f0f/ffffffff/12345678.
SRC1 = 0x01020304DEADBEEF5555555589ABCDEF
FILL = 0x12345678FFFFFFFF0F0F0F0F80000001
EXPECT4 = 0x10203041EADBEEFF555555509ABCDEF8
EXPECT31 = 0x091A2B3CFFFFFFFF87878787C0000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # cc packs src1 (low 4 bits) and
                # imm8 (cc >> 4)
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshldd", ("x", 1), ("x", 3),
                                  2 | 4 << 4, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshldd", ("x", 11), ("x", 12),
                                  10 | 31 << 4))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2 | 0 << 4, 7))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, None, 1, 16, False),
                                  2 | 32 << 4, 8))
                row = dec(mod, MEM_16)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, None, 1, -16, False),
                                  2 | 255 << 4))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False),
                                  2 | 7 << 4))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register (native #UD) and memory
                # (native-valid m32 broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=1 (vpshldq),
                # pp none/F3/F2, m-mmmm 0F/0F38/00
                # (0F38 is vpshldvd variable form),
                # opcode 70 with W=0 (native #UD),
                # opcode 70 with W=1 (vpshldw),
                # opcode 72 with W=0 (native #UD)
                # and W=1 (vpshrdw), opcode 73
                # with W=0 (vpshrdd) and W=1
                # (vpshrdq), reserved EVEX bits,
                # and legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x48, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x68, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x18, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x18, 0x71, 0x09, 0x04],
                            [0x62, 0xF3, 0x6D, 0x88, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x09, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x89, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x00, 0x71, 0xCB, 0x04],
                            [0x62, 0xE3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xB3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6C, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6E, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6F, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF1, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF2, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF0, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF7, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xFB, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x69, 0x08, 0x71, 0xCB, 0x04],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 2: SRC1, 3: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], FILL)
            with self.subTest(mod=mod.__name__, op="imm"):
                # imm8 0/32 give src1, 31/255 mask
                # to 31 (native-verified)
                for imm, expect in ((0, SRC1), (31, EXPECT31),
                                    (32, SRC1), (255, EXPECT31)):
                    m = run(mod, CASE[:-1] + [imm],
                            {1: 0, 2: SRC1, 3: FILL})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: 0, 10: SRC1, 12: FILL})
                self.assertEqual(m.xmm[11], EXPECT31)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] imm8=32 masks to 0, so
                # dest = src1 regardless of fill;
                # use CASE imm8 via MEM form below
                m = run(mod, MEM16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: FILL})
                self.assertEqual(m.xmm[1], SRC1)
                m = run(mod, MEM_16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: FILL})
                self.assertEqual(m.xmm[1], EXPECT31)
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x49, 0x01, 0x04],
                        {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = src1, dest = fill source,
                # src1 = fill source; inputs read
                # before dest written
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xD3, 0x04],
                        {2: SRC1, 3: FILL})
                self.assertEqual(m.xmm[2], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xDB, 0x04],
                        {2: SRC1, 3: SRC1})
                self.assertEqual(m.xmm[3],
                                 0x10203040EADBEEFD555555559ABCDEF8)
                m = run(mod, [0x62, 0xF3, 0x65, 0x08, 0x71, 0xCB, 0x04],
                        {1: 0, 3: FILL})
                self.assertEqual(m.xmm[1],
                                 0x23456781FFFFFFFFF0F0F0F000000018)


if __name__ == "__main__":
    unittest.main()
