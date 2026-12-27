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


# EVEX.128 vpmovzxwd/vpmovzxdq xmm1, xmm3 (objdump-verified)
CASE_WD = [0x62, 0xF2, 0x7D, 0x08, 0x33, 0xCB]
CASE_DQ = [0x62, 0xF2, 0x7D, 0x08, 0x35, 0xCB]
# EVEX.W=1 is ignored for vpmovzxwd (native and objdump
# verified) but native #UD for vpmovzxdq (rejected below)
CASE_WD_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x33, 0xCB]
# vpmovzxwd/vpmovzxdq xmm11, xmm12 (high registers)
HIGH_WD = [0x62, 0x52, 0x7D, 0x08, 0x33, 0xDC]
HIGH_DQ = [0x62, 0x52, 0x7D, 0x08, 0x35, 0xDC]
# memory sources, disp8=1 scaled by 8 (mem64 for both):
# vpmovzxwd xmm1, [rcx+8]; vpmovzxdq xmm1, [rcx+8]
MEM_WD = [0x62, 0xF2, 0x7D, 0x08, 0x33, 0x49, 0x01]
MEM_DQ = [0x62, 0xF2, 0x7D, 0x08, 0x35, 0x49, 0x01]
# vpmovzxdq xmm1, [rcx-8] (disp8=-1 scaled by 8)
MEM_DQ_NEG = [0x62, 0xF2, 0x7D, 0x08, 0x35, 0x49, 0xFF]
# vpmovzxdq xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_DQ = [0x62, 0xB2, 0x7D, 0x08, 0x35, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution): source low words
# 8001 00ff 427f 5ac3 / low dwords 00ff8001 5ac3427f,
# junk above; high bits zero-extend positive.
SRC = 0x2211F0EEDDCCBBAA5AC3427F00FF8001
EXPECT_WD = 0x00005AC30000427F000000FF00008001
EXPECT_DQ = 0x5AC3427F0000000000FF8001


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_WD)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmovzxwd", ("x", 1), ("x", 3), None, 6, 16))
                for raw, op in ((CASE_DQ, "vpmovzxdq"),
                                (CASE_WD_W1, "vpmovzxwd")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), None))
                for raw, op in ((HIGH_WD, "vpmovzxwd"),
                                (HIGH_DQ, "vpmovzxdq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), None))
                # disp8 scaled by 8 for both (mem64 source)
                for raw, op in ((MEM_WD, "vpmovzxwd"),
                                (MEM_DQ, "vpmovzxdq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size),
                                     (op, ("x", 1), ("m", 1, None, 1, 8, False), 7))
                row = dec(mod, MEM_DQ_NEG)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, SIB_DQ)
                self.assertEqual((row.op, row.b),
                                 ("vpmovzxdq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid, wider
                # source) and L'L=11 (native #UD), EVEX.b
                # register and memory (native #UD, no
                # broadcast), z with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1 (native-valid
                # masked, unmodelled), EVEX.vvvv != 1111
                # and EVEX.V'=0 (native #UD, unary),
                # EVEX.W=1 with vpmovzxdq (native #UD),
                # EVEX.R'=0 (dest xmm16-31) and EVEX.X=0
                # with mod=3 (source xmm16-31), pp
                # none/F2 (native #UD) and pp=F3
                # (vpmovdw/vpmovqd, different
                # instructions), m-mmmm 0F/0F3A/00 (native
                # #UD), opcode 34 (vpmovzxwq) / 32
                # (vpmovzxbq, different instructions) and
                # 36 (native #UD), reserved EVEX bits,
                # legacy 66 prefix or REX before EVEX
                # (native #UD), and the VEX form (valid
                # AVX, separate variant)
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x48, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x33, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x35, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x09, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x89, 0x35, 0xCB],
                            [0x62, 0xF2, 0x75, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x05, 0x08, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x35, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x35, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x08, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x35, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x35, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x34, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x32, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x36, 0xCB],
                            [0x62, 0xF2, 0x79, 0x08, 0x33, 0xCB],
                            [0x62, 0xF6, 0x7D, 0x08, 0x35, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x33, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x35, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x33, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x35, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovzxwd"):
                m = run(mod, CASE_WD, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
                self.assertEqual(m.xmm[3], SRC)
                m = run(mod, CASE_WD_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
            with self.subTest(mod=mod.__name__, op="vpmovzxdq"):
                m = run(mod, CASE_DQ, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
                self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_WD, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_WD)
                m = run(mod, HIGH_DQ, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_DQ)
            with self.subTest(mod=mod.__name__, op="mem"):
                # disp8=1 scaled by 8 (native); the mem64
                # source is read at exactly 8 bytes, junk
                # around it and above it in the written
                # block is ignored
                junk = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
                m = run(mod, MEM_WD, {1: 0}, {1: 0x1000},
                        {0x1000: junk, 0x1008: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
                m = run(mod, MEM_DQ, {1: 0}, {1: 0x1000},
                        {0x1000: junk, 0x1008: SRC})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
                m = run(mod, MEM_DQ_NEG, {1: 0}, {1: 0x1010},
                        {0x1008: SRC})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
                # [rcx+r8] SIB with r8=16 (objdump form)
                m = run(mod, SIB_DQ, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovzxwd xmm1, xmm1; vpmovzxdq xmm3, xmm3
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x33, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x35, 0xDB],
                        {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT_DQ)


if __name__ == "__main__":
    unittest.main()
