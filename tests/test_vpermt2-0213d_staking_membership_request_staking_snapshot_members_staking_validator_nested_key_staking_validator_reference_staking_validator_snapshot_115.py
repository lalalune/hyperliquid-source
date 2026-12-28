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


# vpermt2d/vpermt2q xmm1, xmm2, xmm3 (objdump-verified;
# EVEX.W=0 dword lanes, W=1 qword lanes, opcode 7E, 0F38;
# dest xmm1 holds the first table, xmm2 is the index,
# xmm3 the second table)
CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB]
CASE_Q = [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB]
# vpermt2d/vpermt2q xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x7E, 0xDC]
HIGH_Q = [0x62, 0x52, 0xAD, 0x08, 0x7E, 0xDC]
# vpermt2d xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_D = [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0x09]
MEM_D16 = [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0x49, 0x01]
# vpermt2q xmm1, xmm2, [rcx-16]
MEM_Q16 = [0x62, 0xF2, 0xED, 0x08, 0x7E, 0x49, 0xFF]
# vpermt2d xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_D = [0x62, 0xB2, 0x6D, 0x08, 0x7E, 0x0C, 0x01]

# Vectors: index low bits select the lane, the next bit
# (bit 2 dword, bit 1 qword) selects the second table;
# higher index bits are ignored.  Dword tables
# 11111111..44444444 / 55555555..88888888; index lanes
# 0,3,4,7 select 11111111,44444444,55555555,88888888
# and FFFFFFFF,FFFFFFFB,2,80000006 select 88888888,
# 44444444,33333333,77777777 (native-verified)
IDX_D = 0x00000007000000040000000300000000
IDX_D2 = 0x8000000600000002FFFFFFFBFFFFFFFF
TAB1_D = 0x44444444333333332222222211111111
TAB2_D = 0x88888888777777776666666655555555
EXPECT_D = 0x88888888555555554444444411111111
EXPECT_D2 = 0x77777777333333334444444488888888
# qword tables 1111111111111111,2222222222222222 /
# 3333333333333333,4444444444444444; index 0,3 selects
# 1111111111111111,4444444444444444 and 2,1 selects
# 3333333333333333,2222222222222222 (native-verified)
IDX_Q = 0x00000000000000030000000000000000
IDX_Q2 = 0x00000000000000010000000000000002
TAB1_Q = 0x22222222222222221111111111111111
TAB2_Q = 0x44444444444444443333333333333333
EXPECT_Q = 0x44444444444444441111111111111111
EXPECT_Q2 = 0x22222222222222223333333333333333


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermt2d", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermt2q", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermt2d", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermt2q", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b),
                                 ("vpermt2q", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_D)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and EVEX.b memory
                # (native-valid broadcast, unmodelled),
                # z with aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (index xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (second table xmm19+), pp
                # none/F2/F3, m-mmmm 0F/0F3A/00 (native
                # #UD), opcodes 7D/7F (other
                # instructions), reserved EVEX bits
                # (P1 bit2=0, P0 bits) and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x7E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x7E, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x7E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x7E, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermt2d"):
                m = run(mod, CASE_D, {1: TAB1_D, 2: IDX_D, 3: TAB2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                self.assertEqual(m.xmm[2], IDX_D)
                self.assertEqual(m.xmm[3], TAB2_D)
                m = run(mod, CASE_D, {1: TAB1_D, 2: IDX_D2, 3: TAB2_D})
                self.assertEqual(m.xmm[1], EXPECT_D2)
            with self.subTest(mod=mod.__name__, op="vpermt2q"):
                m = run(mod, CASE_Q, {1: TAB1_Q, 2: IDX_Q, 3: TAB2_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
                m = run(mod, CASE_Q, {1: TAB1_Q, 2: IDX_Q2, 3: TAB2_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_D, {11: TAB1_D, 10: IDX_D, 12: TAB2_D})
                self.assertEqual(m.xmm[11], EXPECT_D)
                m = run(mod, HIGH_Q, {11: TAB1_Q, 10: IDX_Q, 12: TAB2_Q})
                self.assertEqual(m.xmm[11], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: TAB1_D, 2: IDX_D}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: TAB2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, MEM_Q16, {1: TAB1_Q, 2: IDX_Q}, {1: 0x1010},
                        {0x1000: TAB2_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermt2d xmm2, xmm2, xmm3 (dest/first
                # table = index) and vpermt2q xmm3, xmm2,
                # xmm3 (dest/first table = second table);
                # all inputs read before dest is written
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xD3],
                        {2: TAB1_D, 3: TAB2_D})
                self.assertEqual(m.xmm[2],
                                 0x55555555444444443333333322222222)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xDB],
                        {2: IDX_Q, 3: TAB2_Q})
                self.assertEqual(m.xmm[3],
                                 0x44444444444444443333333333333333)


if __name__ == "__main__":
    unittest.main()
