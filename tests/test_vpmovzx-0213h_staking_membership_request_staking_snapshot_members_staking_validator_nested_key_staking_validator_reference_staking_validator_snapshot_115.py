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


# EVEX.128 vpmovzxbw/vpmovzxbd/vpmovzxbq xmm1, xmm3 (objdump-verified)
CASE_BW = [0x62, 0xF2, 0x7D, 0x08, 0x30, 0xCB]
CASE_BD = [0x62, 0xF2, 0x7D, 0x08, 0x31, 0xCB]
CASE_BQ = [0x62, 0xF2, 0x7D, 0x08, 0x32, 0xCB]
# EVEX.W=1 is ignored for all three (native and objdump verified)
CASE_BW_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x30, 0xCB]
CASE_BD_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x31, 0xCB]
CASE_BQ_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x32, 0xCB]
# vpmovzxbw/vpmovzxbd/vpmovzxbq xmm11, xmm12 (high registers)
HIGH_BW = [0x62, 0x52, 0x7D, 0x08, 0x30, 0xDC]
HIGH_BD = [0x62, 0x52, 0x7D, 0x08, 0x31, 0xDC]
HIGH_BQ = [0x62, 0x52, 0x7D, 0x08, 0x32, 0xDC]
# memory sources, disp8=1 scaled by operand size:
# vpmovzxbw xmm1, [rcx+8]; vpmovzxbd xmm1, [rcx+4]; vpmovzxbq xmm1, [rcx+2]
MEM_BW = [0x62, 0xF2, 0x7D, 0x08, 0x30, 0x49, 0x01]
MEM_BD = [0x62, 0xF2, 0x7D, 0x08, 0x31, 0x49, 0x01]
MEM_BQ = [0x62, 0xF2, 0x7D, 0x08, 0x32, 0x49, 0x01]
# vpmovzxbw xmm1, [rcx-8] (disp8=-1 scaled by 8)
MEM_BW_NEG = [0x62, 0xF2, 0x7D, 0x08, 0x30, 0x49, 0xFF]
# vpmovzxbq xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_BQ = [0x62, 0xB2, 0x7D, 0x08, 0x32, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution): source low bytes
# 01 80 ff 00 7f 42 c3 5a, junk above; 0x80/0xff zero-extend
# positive.  Packed little-endian.
SRC = 0x2211F0EEDDCCBBAA5AC3427F00FF8001
EXPECT_BW = 0x005A00C30042007F000000FF00800001
EXPECT_BD = 0x00000000000000FF0000008000000001
EXPECT_BQ = 0x00000000000000800000000000000001


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_BW)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmovzxbw", ("x", 1), ("x", 3), None, 6, 16))
                for raw, op in ((CASE_BD, "vpmovzxbd"), (CASE_BQ, "vpmovzxbq"),
                                (CASE_BW_W1, "vpmovzxbw"), (CASE_BD_W1, "vpmovzxbd"),
                                (CASE_BQ_W1, "vpmovzxbq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), None))
                for raw, op in ((HIGH_BW, "vpmovzxbw"), (HIGH_BD, "vpmovzxbd"),
                                (HIGH_BQ, "vpmovzxbq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), None))
                # disp8 scaled by 8 / 4 / 2 per operand size
                for raw, op, disp in ((MEM_BW, "vpmovzxbw", 8),
                                      (MEM_BD, "vpmovzxbd", 4),
                                      (MEM_BQ, "vpmovzxbq", 2)):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size),
                                     (op, ("x", 1), ("m", 1, None, 1, disp, False), 7))
                row = dec(mod, MEM_BW_NEG)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, SIB_BQ)
                self.assertEqual((row.op, row.b),
                                 ("vpmovzxbq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid, wider
                # source) and L'L=11 (native #UD), EVEX.b
                # register and memory (native #UD, no
                # broadcast), z with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1 (native-valid
                # masked, unmodelled), EVEX.vvvv != 1111
                # and EVEX.V'=0 (native #UD, unary),
                # EVEX.R'=0 (dest xmm16-31) and EVEX.X=0
                # with mod=3 (source xmm16-31), pp
                # none/F2 (native #UD) and pp=F3
                # (vpmovwb/vpmovdb/vpmovqb, different
                # instructions), m-mmmm 0F/0F3A/00 (native
                # #UD), opcode 2F (native #UD) and 33
                # (vpmovzxwd, different instruction),
                # reserved EVEX bits, legacy 66 prefix or
                # REX before EVEX (native #UD), and the
                # VEX form (valid AVX, separate variant)
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x48, 0x31, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x32, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x30, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x31, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x32, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x09, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x89, 0x31, 0xCB],
                            [0x62, 0xF2, 0x75, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x05, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x30, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x30, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x31, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x30, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x30, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x30, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x08, 0x30, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x2F, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x79, 0x08, 0x30, 0xCB],
                            [0x62, 0xF6, 0x7D, 0x08, 0x30, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x30, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x30, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x30, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovzxbw"):
                m = run(mod, CASE_BW, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
                self.assertEqual(m.xmm[3], SRC)
                m = run(mod, CASE_BW_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
            with self.subTest(mod=mod.__name__, op="vpmovzxbd"):
                m = run(mod, CASE_BD, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BD)
                m = run(mod, CASE_BD_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BD)
            with self.subTest(mod=mod.__name__, op="vpmovzxbq"):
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
                # disp8=1 scaled by 8/4/2 (native); the
                # mem64/mem32/mem16 source is read at
                # exactly that width, junk around it and
                # above it in the written block is ignored
                junk = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
                m = run(mod, MEM_BW, {1: 0}, {1: 0x1000},
                        {0x1000: junk, 0x1008: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
                m = run(mod, MEM_BD, {1: 0}, {1: 0x1000},
                        {0x1000: junk, 0x1004: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BD)
                m = run(mod, MEM_BQ, {1: 0}, {1: 0x1000},
                        {0x1000: junk, 0x1002: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BQ)
                m = run(mod, MEM_BW_NEG, {1: 0}, {1: 0x1010},
                        {0x1008: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BW)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_BQ, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BQ)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovzxbw xmm3, xmm3; vpmovzxbq xmm1, xmm1
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x30, 0xDB],
                        {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT_BW)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x32, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT_BQ)


if __name__ == "__main__":
    unittest.main()
