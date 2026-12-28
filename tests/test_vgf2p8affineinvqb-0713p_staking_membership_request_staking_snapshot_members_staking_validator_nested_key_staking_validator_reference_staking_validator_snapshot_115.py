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


# vgf2p8affineinvqb xmm1, xmm2, xmm3, 0 (EVEX form,
# native-verified; EVEX.128.66.0F3A.W1 CF /r ib)
CASE = [0x62, 0xF3, 0xED, 0x08, 0xCF, 0xCB, 0x00]
# vgf2p8affineinvqb xmm11, xmm10, xmm12, 15 (high)
HIGH = [0x62, 0x53, 0xAD, 0x08, 0xCF, 0xDC, 0x0F]
# vgf2p8affineinvqb xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16], 0 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0xED, 0x08, 0xCF, 0x09, 0x00]
MEM16 = [0x62, 0xF3, 0xED, 0x08, 0xCF, 0x49, 0x01, 0x00]
MEM_16 = [0x62, 0xF3, 0xED, 0x08, 0xCF, 0x49, 0xFF, 0x00]
# vgf2p8affineinvqb xmm1, xmm2, [rcx+r8], 1 (SIB)
SIB = [0x62, 0xB3, 0xED, 0x08, 0xCF, 0x0C, 0x01, 0x01]

# Native vectors: data bytes 01 02 04 08 10 20
# 40 80 ff 00 53 a5 01 80 3c c3 (low to high),
# matrix bytes 01 02 04 08 10 20 40 80 in each
# qword, so each data byte is first replaced by
# its GF(2^8) multiplicative inverse modulo
# x^8+x^4+x^3+x+1 (zero maps to zero), matrix
# byte k then selects inverted-data bit k into
# output bit 7-k (bit reversal), and imm8 is
# XORed into every byte.
DATA = 0xc33c8001a55300ff8040201008040201
MATRIX = 0x80402010080402018040201008040201
EXPECT0 = 0xc5eec1801d530038c1b85c2e17d3b180
EXPECT53 = 0x96bd92d34e00536b92eb0f7d4480e2d3
EXPECTFF = 0x3a113e7fe2acffc73e47a3d1e82c4e7f
EXPECT15 = 0xcae1ce8f125c0f37ceb7532118dcbe8f
EXPECT_SAME = 0xc1b85c2e17d3b180c1b85c2e17d3b180
EXPECT_ALL53 = 0x53535353535353535353535353535353
# Matrix low qword row 0 = ff only (output bit 7
# = inverted-data parity), high qword row 7
# = ff only (output bit 0 = inverted parity)
ROW_MATRIX = 0xff0000000000000000000000000000ff
EXPECT_ROW = 0x0101000000018000000000800080


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vgf2p8affineinvqb", ("x", 1), ("x", 3), 2, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vgf2p8affineinvqb", ("x", 11), ("x", 12), 250))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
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
                # (native-valid qword broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=0 (native #UD),
                # pp F3/F2/none, m-mmmm 0F/00/0F38
                # (native #UD), opcode CE
                # (vgf2p8affineqb, native-valid),
                # opcode CD (native #UD), reserved
                # EVEX bits incl. EVEX.U=0, the VEX
                # form, and a legacy 66 prefix or
                # REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x28, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x48, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x68, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x18, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x18, 0xCF, 0x09, 0x00],
                            [0x62, 0xF3, 0xED, 0x88, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x09, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x89, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x00, 0xCF, 0xCB, 0x00],
                            [0x62, 0xE3, 0xED, 0x08, 0xCF, 0xC3, 0x00],
                            [0x62, 0xB3, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEE, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEF, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEC, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF0, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF2, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x08, 0xCE, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x08, 0xCD, 0xCB, 0x00],
                            [0x62, 0xF7, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x62, 0xF3, 0xE9, 0x08, 0xCF, 0xCB, 0x00],
                            [0xC4, 0xE3, 0xE9, 0xCF, 0xCB, 0x00],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0xCF, 0xCB, 0x00],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0xCF, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: (1 << 128) - 1, 2: DATA, 3: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT0)
                self.assertEqual(m.xmm[2], DATA)
                self.assertEqual(m.xmm[3], MATRIX)
                m = run(mod, CASE[:-1] + [0x53], {2: DATA, 3: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT53)
                m = run(mod, CASE[:-1] + [0xFF], {2: DATA, 3: MATRIX})
                self.assertEqual(m.xmm[1], EXPECTFF)
                # zero data or zero matrix: imm8 only
                m = run(mod, CASE[:-1] + [0x53], {2: 0, 3: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT_ALL53)
                m = run(mod, CASE[:-1] + [0x53], {2: DATA, 3: 0})
                self.assertEqual(m.xmm[1], EXPECT_ALL53)
                # per-qword matrix row selection
                m = run(mod, CASE, {2: DATA, 3: ROW_MATRIX})
                self.assertEqual(m.xmm[1], EXPECT_ROW)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {10: DATA, 12: MATRIX})
                self.assertEqual(m.xmm[11], EXPECT15)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: DATA}, {1: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1010: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT0)
                m = run(mod, MEM_16, {2: DATA}, {1: 0x1010},
                        {0x1000: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT0)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = data source, dest = matrix
                # source, both sources same register;
                # inputs read before dest is written
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0xCF, 0xD3, 0x00],
                        {2: DATA, 3: MATRIX})
                self.assertEqual(m.xmm[2], EXPECT0)
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0xCF, 0xDB, 0x00],
                        {2: DATA, 3: MATRIX})
                self.assertEqual(m.xmm[3], EXPECT0)
                m = run(mod, [0x62, 0xF3, 0xE5, 0x08, 0xCF, 0xCB, 0x00],
                        {3: MATRIX})
                self.assertEqual(m.xmm[1], EXPECT_SAME)


if __name__ == "__main__":
    unittest.main()
