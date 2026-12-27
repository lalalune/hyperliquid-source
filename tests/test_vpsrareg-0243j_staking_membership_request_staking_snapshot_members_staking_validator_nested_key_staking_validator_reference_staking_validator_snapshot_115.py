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


# {evex} vpsraw/vpsrad xmm1, xmm2, xmm3 (objdump-verified)
CASE_W = [0x62, 0xF1, 0x6D, 0x08, 0xE1, 0xCB]
CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0xE2, 0xCB]
# vpsraw with EVEX.W=1 (W ignored, native-identical)
CASE_W1 = [0x62, 0xF1, 0xED, 0x08, 0xE1, 0xCB]
# vpsraw/vpsrad xmm11, xmm10, xmm12 (high registers)
HIGH_W = [0x62, 0x51, 0x2D, 0x08, 0xE1, 0xDC]
HIGH_D = [0x62, 0x51, 0x2D, 0x08, 0xE2, 0xDC]
# vpsraw xmm1, xmm2, [rcx] / vpsrad xmm1, xmm2, [rcx+16]
# (disp8 scaled by 16) / vpsraw xmm1, xmm2, [rcx-16]
MEM_W = [0x62, 0xF1, 0x6D, 0x08, 0xE1, 0x09]
MEM_D16 = [0x62, 0xF1, 0x6D, 0x08, 0xE2, 0x49, 0x01]
MEM_W16 = [0x62, 0xF1, 0x6D, 0x08, 0xE1, 0x49, 0xFF]
# vpsrad xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_D = [0x62, 0xB1, 0x6D, 0x08, 0xE2, 0x0C, 0x01]

# Native vectors (AVX512BW/F/VL execution): word lanes
# 8001,FFFF,1234,8000,00FF,AAAA,5555,0001 and dword
# lanes 80000001,FFFFFFFF,12345678,0000FFFF (packed LE).
# Count is the low 64 bits of the count operand (upper
# bits ignored, native-verified with upper bits all set);
# a count at/above the lane width gives all sign bits.
SRC_W = 0x00015555AAAA00FF80001234FFFF8001
EXPECT_W3 = 0x00000AAAF555001FF0000246FFFFF000
EXPECT_W15 = 0x00000000FFFF0000FFFF0000FFFFFFFF
SRC_D = 0x0000FFFF12345678FFFFFFFF80000001
EXPECT_D3 = 0x00001FFF02468ACFFFFFFFFFF0000000
EXPECT_D31 = 0x0000000000000000FFFFFFFFFFFFFFFF
UPPER = (1 << 128) - (1 << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsraw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsrad", ("x", 1), ("x", 3), 2))
                row = dec(mod, CASE_W1)
                self.assertEqual(row.op, "vpsraw")
                row = dec(mod, HIGH_W)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsraw", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsrad", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_W)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2, 6))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.b),
                                 ("vpsraw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_D)
                self.assertEqual((row.op, row.b),
                                 ("vpsrad", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory count (native #UD; no broadcast
                # form), z with aaa=0 (native #UD),
                # writemask aaa=2 and z+aaa=2 (native-valid
                # masked, unmodelled), EVEX.V'=0 (src
                # xmm18+), EVEX.R'=0 (dest xmm17+),
                # EVEX.X=0 with mod=3 (count xmm19+), pp
                # none/F3/F2 and m-mmmm 0F38/0F3A (native
                # #UD), E2 with EVEX.W=1 (vpsraq, different
                # instruction), opcode E0 (different
                # instruction), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (native #UD)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xE1, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x8A, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xE1, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE0, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xE1, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xE1, 0xCB],
                            [0xC5, 0xE9, 0xE1, 0xCB],
                            [0xC5, 0xE9, 0xE2, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsraw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC_W, 3: 3 | UPPER})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                self.assertEqual(m.xmm[2], SRC_W)
                m = run(mod, CASE_W1, {1: 0, 2: SRC_W, 3: 3})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                for cnt, expect in ((0, SRC_W), (15, EXPECT_W15),
                                    (16, EXPECT_W15), (19, EXPECT_W15),
                                    ((1 << 63) + 3, EXPECT_W15)):
                    m = run(mod, CASE_W, {1: 0, 2: SRC_W, 3: cnt | UPPER})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="vpsrad"):
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: 3 | UPPER})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                for cnt in (31, 32, 33, (1 << 64) - 29):
                    m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: cnt})
                    self.assertEqual(m.xmm[1], EXPECT_D31)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_W, {11: 0, 10: SRC_W, 12: 3})
                self.assertEqual(m.xmm[11], EXPECT_W3)
                m = run(mod, HIGH_D, {11: 0, 10: SRC_D, 12: 3})
                self.assertEqual(m.xmm[11], EXPECT_D3)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_W, {1: 0, 2: SRC_W}, {1: 0x1000},
                        {0x1000: 3 | UPPER})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: 0, 2: SRC_D}, {1: 0x1000},
                        {0x1000: 99, 0x1010: 3 | UPPER})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                m = run(mod, MEM_W16, {1: 0, 2: SRC_W}, {1: 0x1010},
                        {0x1000: 3})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_D, {1: 0, 2: SRC_D}, {1: 0x1000, 8: 16},
                        {0x1010: 3 | UPPER})
                self.assertEqual(m.xmm[1], EXPECT_D3)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpsraw xmm2, xmm2, xmm3 (dest = src)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xE1, 0xD3],
                        {2: SRC_W, 3: 3})
                self.assertEqual(m.xmm[2], EXPECT_W3)
                # vpsrad xmm3, xmm2, xmm3 (dest = count)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xE2, 0xDB],
                        {2: SRC_D, 3: 3})
                self.assertEqual(m.xmm[3], EXPECT_D3)


if __name__ == "__main__":
    unittest.main()
