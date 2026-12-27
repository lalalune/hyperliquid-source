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


# {evex} vpermi2d/vpermi2q xmm1, xmm2, xmm3 (objdump-verified;
# EVEX.W=0 dword lanes, W=1 qword lanes, opcode 76, 0F38;
# dest xmm1 holds the index, xmm2 is the first table,
# xmm3 the second table)
CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB]
CASE_Q = [0x62, 0xF2, 0xED, 0x08, 0x76, 0xCB]
# vpermi2d/vpermi2q xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x76, 0xDC]
HIGH_Q = [0x62, 0x52, 0xAD, 0x08, 0x76, 0xDC]
# vpermi2d xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_D = [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x09]
MEM_D16 = [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x49, 0x01]
# vpermi2q xmm1, xmm2, [rcx-16]
MEM_Q16 = [0x62, 0xF2, 0xED, 0x08, 0x76, 0x49, 0xFF]
# vpermi2d xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_D = [0x62, 0xB2, 0x6D, 0x08, 0x76, 0x0C, 0x01]

# Vectors: index low bits select the lane, the next bit
# (bit 2 dword, bit 1 qword) selects the second table,
# higher bits incl. MSB ignored (native-verified).
# dword tables 11111111..44444444 / 55555555..88888888;
# index 0,7,FFFFFFF8,80000006 selects 11111111,88888888,
# 11111111,77777777 (packed little-endian)
IDX_D = 0x80000006FFFFFFF80000000700000000
TAB1_D = 0x44444444333333332222222211111111
TAB2_D = 0x88888888777777776666666655555555
EXPECT_D = 0x77777777111111118888888811111111
# qword tables 1111..1111,2222..2222 / 3333..3333,
# 4444..4444; index FFFFFFFFFFFFFFFE,8000000000000001
# selects 3333..3333,2222..2222 (native-verified)
IDX_Q = 0x8000000000000001FFFFFFFFFFFFFFFE
TAB1_Q = 0x22222222222222221111111111111111
TAB2_Q = 0x44444444444444443333333333333333
EXPECT_Q = 0x22222222222222223333333333333333


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermi2d", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2q", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2d", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermi2q", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b),
                                 ("vpermi2q", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_D)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and EVEX.b memory
                # (native-valid m32/m64 broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked, unmodelled),
                # EVEX.V'=0 (first table xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0
                # with mod=3 (second table xmm19+),
                # pp none/F2/F3, m-mmmm 0F/0F3A/00,
                # opcodes 75/77, reserved EVEX bits
                # (P1 bit2=0, P0 bits) and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x76, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x76, 0x09],
                            [0x62, 0xF2, 0xED, 0x18, 0x76, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x76, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x76, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x76, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x76, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x76, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x76, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermi2d"):
                m = run(mod, CASE_D, {1: IDX_D, 2: TAB1_D, 3: TAB2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                self.assertEqual(m.xmm[2], TAB1_D)
                self.assertEqual(m.xmm[3], TAB2_D)
            with self.subTest(mod=mod.__name__, op="vpermi2q"):
                m = run(mod, CASE_Q, {1: IDX_Q, 2: TAB1_Q, 3: TAB2_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_D, {11: IDX_D, 10: TAB1_D, 12: TAB2_D})
                self.assertEqual(m.xmm[11], EXPECT_D)
                m = run(mod, HIGH_Q, {11: IDX_Q, 10: TAB1_Q, 12: TAB2_Q})
                self.assertEqual(m.xmm[11], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: IDX_D, 2: TAB1_D}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: TAB2_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, MEM_Q16, {1: IDX_Q, 2: TAB1_Q}, {1: 0x1010},
                        {0x1000: TAB2_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermi2d xmm2, xmm2, xmm3 (dest/index =
                # first table) and vpermi2q xmm3, xmm2, xmm3
                # (dest/index = second table)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0xD3],
                        {2: IDX_D, 3: TAB2_D})
                self.assertEqual(m.xmm[2],
                                 0x77777777000000008888888800000000)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x76, 0xDB],
                        {2: TAB1_Q, 3: IDX_Q})
                self.assertEqual(m.xmm[3],
                                 0x2222222222222222FFFFFFFFFFFFFFFE)


if __name__ == "__main__":
    unittest.main()
