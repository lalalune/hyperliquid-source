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


# {evex} vpsravd/vpsravq xmm1, xmm2, xmm3 (objdump-verified)
CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB]
CASE_Q = [0x62, 0xF2, 0xED, 0x08, 0x46, 0xCB]
# vpsravd/vpsravq xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x46, 0xDC]
HIGH_Q = [0x62, 0x52, 0xAD, 0x08, 0x46, 0xDC]
# vpsravd xmm1, xmm2, [rcx] / vpsravq xmm1, xmm2, [rcx+16]
# (disp8 scaled by 16) / vpsravd xmm1, xmm2, [rcx-16]
MEM_D = [0x62, 0xF2, 0x6D, 0x08, 0x46, 0x09]
MEM_Q16 = [0x62, 0xF2, 0xED, 0x08, 0x46, 0x49, 0x01]
MEM_D16 = [0x62, 0xF2, 0x6D, 0x08, 0x46, 0x49, 0xFF]
# vpsravq xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_Q = [0x62, 0xB2, 0xED, 0x08, 0x46, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution): dword lanes
# 80000001,FFFFFFFF,12345678,0000FFFF and qword lanes
# 8000000000000001,123456789ABCDEF0 (packed LE).  Each
# count lane shifts its own lane; the count is not
# masked, so a count at/above the lane width gives all
# sign bits for that lane.
SRC_D = 0x0000FFFF12345678FFFFFFFF80000001
EXPECT_D3 = 0x00001FFF02468ACFFFFFFFFFF0000000
EXPECT_D31 = 0x0000000000000000FFFFFFFFFFFFFFFF
SRC_Q = 0x123456789ABCDEF08000000000000001
EXPECT_Q3 = 0x02468ACF13579BDEF000000000000000
EXPECT_Q63 = 0x0000000000000000FFFFFFFFFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsravd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsravq", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsravd", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsravq", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2, 6))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b, row.size),
                                 ("vpsravq", ("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b),
                                 ("vpsravd", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b),
                                 ("vpsravq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and memory broadcast
                # (native-valid, unmodelled), z with
                # aaa=0 (native #UD), writemask aaa=2 and
                # z+aaa=2 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src xmm16+),
                # EVEX.R'=0 (dest xmm16+), EVEX.X=0 with
                # mod=3 (count xmm16+), pp none/F3/F2
                # and m-mmmm 0F/0F3A (native #UD),
                # opcode 45 (different instruction),
                # legacy 66 prefix or REX before EVEX
                # (native #UD), the VEX vpsravd form
                # (native-valid AVX2, separate variant)
                # and VEX with W=1 (native #UD)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x46, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x8A, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x46, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x46, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x45, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x46, 0xCB],
                            [0xC4, 0xE2, 0xE9, 0x46, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsravd"):
                cnt3 = 3 | 3 << 32 | 3 << 64 | 3 << 96
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: cnt3})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                self.assertEqual(m.xmm[2], SRC_D)
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: 0})
                self.assertEqual(m.xmm[1], SRC_D)
                for cnt in (31, 32, 33, 64, 256, 0xFFFFFF03):
                    packed = cnt | cnt << 32 | cnt << 64 | cnt << 96
                    m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: packed})
                    self.assertEqual(m.xmm[1], EXPECT_D31)
                # per-lane counts 0,3,31,32 (native)
                packed = 0 | 3 << 32 | 31 << 64 | 32 << 96
                m = run(mod, CASE_D, {1: 0, 2: SRC_D, 3: packed})
                self.assertEqual(m.xmm[1],
                                 0x0000000000000000FFFFFFFF80000001)
            with self.subTest(mod=mod.__name__, op="vpsravq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: 3 | 3 << 64})
                self.assertEqual(m.xmm[1], EXPECT_Q3)
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: 0})
                self.assertEqual(m.xmm[1], SRC_Q)
                for cnt in (63, 64, 65, 128, 256,
                            0xFFFFFFFFFFFFFF03):
                    m = run(mod, CASE_Q,
                            {1: 0, 2: SRC_Q, 3: cnt | cnt << 64})
                    self.assertEqual(m.xmm[1], EXPECT_Q63)
                # per-lane counts 3,64 (native)
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q, 3: 3 | 64 << 64})
                self.assertEqual(m.xmm[1],
                                 0x0000000000000000F000000000000000)
            with self.subTest(mod=mod.__name__, op="high"):
                cnt3 = 3 | 3 << 32 | 3 << 64 | 3 << 96
                m = run(mod, HIGH_D, {11: 0, 10: SRC_D, 12: cnt3})
                self.assertEqual(m.xmm[11], EXPECT_D3)
                m = run(mod, HIGH_Q, {11: 0, 10: SRC_Q, 12: 3 | 3 << 64})
                self.assertEqual(m.xmm[11], EXPECT_Q3)
            with self.subTest(mod=mod.__name__, op="mem"):
                cnt3 = 3 | 3 << 32 | 3 << 64 | 3 << 96
                m = run(mod, MEM_D, {1: 0, 2: SRC_D}, {1: 0x1000},
                        {0x1000: cnt3})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_Q16, {1: 0, 2: SRC_Q}, {1: 0x1000},
                        {0x1000: 99, 0x1010: 3 | 3 << 64})
                self.assertEqual(m.xmm[1], EXPECT_Q3)
                m = run(mod, MEM_D16, {1: 0, 2: SRC_D}, {1: 0x1010},
                        {0x1000: cnt3})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_Q, {1: 0, 2: SRC_Q}, {1: 0x1000, 8: 16},
                        {0x1010: 3 | 3 << 64})
                self.assertEqual(m.xmm[1], EXPECT_Q3)
            with self.subTest(mod=mod.__name__, op="alias"):
                cnt3 = 3 | 3 << 32 | 3 << 64 | 3 << 96
                # vpsravd xmm2, xmm2, xmm3 (dest = src)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x46, 0xD3],
                        {2: SRC_D, 3: cnt3})
                self.assertEqual(m.xmm[2], EXPECT_D3)
                # vpsravq xmm3, xmm2, xmm3 (dest = count)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x46, 0xDB],
                        {2: SRC_Q, 3: 3 | 3 << 64})
                self.assertEqual(m.xmm[3], EXPECT_Q3)


if __name__ == "__main__":
    unittest.main()
