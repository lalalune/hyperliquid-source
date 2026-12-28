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


# vpshldw xmm1, xmm2, xmm3, 4 (objdump-verified
# EVEX form; EVEX.128.66.0F3A.W1 70 /r ib)
CASE = [0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04]
# vpshldw xmm11, xmm10, xmm12, 4 (high registers)
HIGH = [0x62, 0x53, 0xAD, 0x08, 0x70, 0xDC, 0x04]
# vpshldw xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16], 4 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0xED, 0x08, 0x70, 0x09, 0x04]
MEM16 = [0x62, 0xF3, 0xED, 0x08, 0x70, 0x49, 0x01, 0x04]
MEM_16 = [0x62, 0xF3, 0xED, 0x08, 0x70, 0x49, 0xFF, 0x04]
# vpshldw xmm1, xmm2, [rcx+r8], 4 (SIB index)
SIB = [0x62, 0xB3, 0xED, 0x08, 0x70, 0x0C, 0x01, 0x04]

# Vectors (native-verified via _mm_shldi_epi16
# intrinsic and EVEX byte execution): src1 word
# lanes abcd/8001/ffff/0f0f/1234/ff00/3333/cccc
# shifted left by imm8, low bits filled from
# src2 lanes fff4/1230/00ff/ab11/0001/0010/
# 000f/0008.  imm8=4 gives bcdf/0011/fff0/f0fa/
# 2340/f000/3330/ccc0; imm8=0 and 16 (masked to
# 0) give src1; imm8=15 and 255 (masked to 15)
# give fffa/8918/807f/d588/0000/0008/8007/0004.
SRC1 = 0xCCCC3333FF0012340F0FFFFF8001ABCD
SRC2 = 0x0008000F00100001AB1100FF1230FFF4
EXPECT = 0xCCC03330F0002340F0FAFFF00011BCDF
EXPECT15 = 0x0004800700080000D588807F8918FFFA
GARBAGE = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshldw", ("x", 1), ("x", 3), 2 | 4 << 4, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshldw", ("x", 11), ("x", 12), 10 | 4 << 4))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2 | 4 << 4, 7))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size), (("m", 1, 8, 1, 0, False), 8))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register and memory (both native
                # #UD; no broadcast form), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid
                # masked), EVEX.V'=0, EVEX.R'=0,
                # EVEX.X=0 with mod=3 (xmm16-31),
                # EVEX.W=0 (native #UD), pp
                # none/F3/F2, m-mmmm 0F/00, m-mmmm
                # 0F38 (vpshldvw variable form),
                # opcode 71 with W=0/W=1
                # (vpshld/vpshldq imm8), opcode 72
                # with W=0 (native #UD) and W=1
                # (vpshrdw imm8), opcode 73 with
                # W=0/W=1, reserved EVEX bits, and
                # legacy 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x28, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x48, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x68, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x70, 0x09, 0x04],
                            [0x62, 0xF3, 0xED, 0x88, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x09, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x89, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x00, 0x70, 0xCB, 0x04],
                            [0x62, 0xE3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xB3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEC, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEE, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEF, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF1, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF2, 0xED, 0x08, 0x70, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF7, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xFB, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0xE9, 0x08, 0x70, 0xCB, 0x04],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: GARBAGE, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: GARBAGE, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: GARBAGE, 2: SRC1}, {1: 0x1000},
                        {0x1000: GARBAGE, 0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: GARBAGE, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="imm"):
                # imm8 0/15/16/255 mask to 0/15/0/15
                # (native-verified masking)
                for imm, expect in ((0, SRC1), (15, EXPECT15),
                                    (16, SRC1), (255, EXPECT15)):
                    m = run(mod, CASE[:-1] + [imm],
                            {1: GARBAGE, 2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = src1, dest = src2, and
                # src1 = src2; sources are read
                # before dest is written
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x70, 0xD3, 0x04],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[2], EXPECT)
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x70, 0xDB, 0x04],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[3], EXPECT)
                m = run(mod, [0x62, 0xF3, 0xE5, 0x08, 0x70, 0xCB, 0x04],
                        {1: GARBAGE, 3: SRC1})
                self.assertEqual(m.xmm[1],
                                 0xCCCC3333F00F2341F0F0FFFF0018BCDA)


if __name__ == "__main__":
    unittest.main()

