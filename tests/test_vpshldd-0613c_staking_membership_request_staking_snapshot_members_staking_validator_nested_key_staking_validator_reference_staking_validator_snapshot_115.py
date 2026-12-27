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
# EVEX form; EVEX.NDS.128.66.0F3A.W0 71 /r ib)
CASE = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04]
# vpshldd xmm11, xmm10, xmm12, 15 (high regs)
HIGH = [0x62, 0x53, 0x2D, 0x08, 0x71, 0xDC, 0x0F]
# vpshldd xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16], 4 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x09, 0x04]
MEM16 = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x49, 0x01, 0x04]
MEM_16 = [0x62, 0xF3, 0x6D, 0x08, 0x71, 0x49, 0xFF, 0x04]
# vpshldd xmm1, xmm2, [rcx+r8], 1 (SIB index)
SIB = [0x62, 0xB3, 0x6D, 0x08, 0x71, 0x0C, 0x01, 0x01]

# Native vectors: src1 dwords 12345678,
# 80000000, ffffffff, 00000001 and src2 dwords
# 9abcdef0, 00000001, 80000000, ffffffff (low
# to high); count = imm8 & 31, result dword =
# src1 if count == 0 else (src1 << count) |
# (src2 >> (32 - count)).
SRC1 = 0x00000001ffffffff8000000012345678
SRC2 = 0xffffffff80000000000000019abcdef0
EXPECT4 = 0x0000001ffffffff80000000023456789
EXPECT31 = 0xffffffffc0000000000000004d5e6f78
EXPECT15 = 0x0000ffffffffc000000000002b3c4d5e
EXPECT_SAME = 0xffffffff0000000800000010abcdef09


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshldd", ("x", 1), ("x", 3), 66, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshldd", ("x", 11), ("x", 12), 250))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 66))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register (native #UD) and memory
                # (native-valid dword broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=1 (vpshldq),
                # pp F3/F2/none, m-mmmm 0F/00
                # (native #UD), m-mmmm 0F38
                # (vpshldvd), opcode 70 W=0 (native
                # #UD), opcode 73 (vpshrdd),
                # reserved EVEX bits incl.
                # EVEX.U=0, and a legacy 66 prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x48, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x68, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x18, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x18, 0x71, 0x09, 0x04],
                            [0x62, 0xF3, 0x6D, 0x88, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x09, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x89, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x00, 0x71, 0xCB, 0x04],
                            [0x62, 0xE3, 0x6D, 0x08, 0x71, 0xC3, 0x04],
                            [0x62, 0xB3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6E, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6F, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6C, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF1, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF0, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF2, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF7, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x69, 0x08, 0x71, 0xCB, 0x04],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: (1 << 128) - 1, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT4)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                # imm8 0 and 32: count 0, src1 unchanged
                for imm in (0x00, 0x20):
                    m = run(mod, CASE[:-1] + [imm], {2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], SRC1)
                # imm8 31 and 255: count 31
                for imm in (0x1F, 0xFF):
                    m = run(mod, CASE[:-1] + [imm], {2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], EXPECT31)
                m = run(mod, CASE, {2: 0, 3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT15)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SRC1}, {1: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, MEM_16, {2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT4)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source, dest = second
                # source, both sources same register;
                # inputs read before dest is written
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xD3, 0x04],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[2], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xDB, 0x04],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[3], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0x65, 0x08, 0x71, 0xCB, 0x04],
                        {3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_SAME)


if __name__ == "__main__":
    unittest.main()
