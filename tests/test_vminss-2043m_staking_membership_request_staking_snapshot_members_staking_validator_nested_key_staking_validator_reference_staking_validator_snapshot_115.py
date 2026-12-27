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


# vminss xmm1, xmm2, xmm3 (canonical 2-byte VEX, pp=F3)
CASE = [0xC5, 0xEA, 0x5D, 0xCB]


def packf(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(lanes))


# Native AVX vectors (bit patterns, lane 0 first).  The first
# source upper lanes are a sentinel; the old dest and the
# second source carry different sentinels, so the expected
# upper lanes prove bits 127:32 come from the first source.
UP = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC]
OLD = packf([0xDEADBEEF, 0x11111111, 0x22222222, 0x33333333])
S1 = packf([0x3FC00000] + UP)          # 1.5, sentinel upper
S2 = packf([0x40200000, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF])
EXPECT = packf([0x3FC00000] + UP)      # 1.5 wins, upper from S1


def with_low(bits):
    return packf([bits] + UP)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vminss", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6A, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0xEA, 0x5D, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vminss", ("x", 1), ("x", 3), 2, 5))
                # vminss xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2A, 0x5D, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vminss xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xEA, 0x5D, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vminss", ("x", 1), "m", 16, 2, 5))
                # vminss xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xEA, 0x5D, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none (vminps)/66/F2 (vminsd) in
                # C5 and C4 forms, m-mmmm 0F38/0F3A/none,
                # opcode 5F vmaxss, legacy 66/F3 prefix or
                # REX before VEX, and the EVEX form are
                # rejected.
                for raw in ([0xC5, 0xEE, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x6E, 0x5D, 0xCB],
                            [0xC5, 0xE8, 0x5D, 0xCB],
                            [0xC5, 0xE9, 0x5D, 0xCB],
                            [0xC5, 0xEB, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x5D, 0xCB],
                            [0xC4, 0xE2, 0x6A, 0x5D, 0xCB],
                            [0xC4, 0xE3, 0x6A, 0x5D, 0xCB],
                            [0xC4, 0xE0, 0x6A, 0x5D, 0xCB],
                            [0xC5, 0xEA, 0x5F, 0xCB],
                            [0x66, 0xC5, 0xEA, 0x5D, 0xCB],
                            [0xF3, 0xC5, 0xEA, 0x5D, 0xCB],
                            [0x48, 0xC5, 0xEA, 0x5D, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x5D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # 1.5 vs 2.5: first wins low; upper lanes
                # from first source, not old dest (OLD).
                m = run(mod, CASE, {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="src1-less"):
                # 3.5 vs -1.0: second source wins low.
                m = run(mod, CASE, {1: OLD, 2: with_low(0x40600000),
                                    3: with_low(0xBF800000)})
                self.assertEqual(m.xmm[1], with_low(0xBF800000))
            with self.subTest(mod=mod.__name__, op="signed-zeros"):
                # Equal zeros: second operand returned, both
                # orders (native: -0/+0 -> +0, +0/-0 -> -0).
                m = run(mod, CASE, {1: OLD, 2: with_low(0x80000000),
                                    3: with_low(0x00000000)})
                self.assertEqual(m.xmm[1], with_low(0x00000000))
                m = run(mod, CASE, {1: OLD, 2: with_low(0x00000000),
                                    3: with_low(0x80000000)})
                self.assertEqual(m.xmm[1], with_low(0x80000000))
            with self.subTest(mod=mod.__name__, op="nan"):
                # NaN first loses to numeric second; NaN
                # second returned bit-exactly incl. sNaN
                # payload (not quieted) and negative qNaN.
                for nan in (0x7FC00001, 0x7F800001, 0xFFC12345):
                    m = run(mod, CASE, {1: OLD, 2: with_low(nan),
                                        3: with_low(0x3F800000)})
                    self.assertEqual(m.xmm[1], with_low(0x3F800000))
                    m = run(mod, CASE, {1: OLD, 2: with_low(0x3F800000),
                                        3: with_low(nan)})
                    self.assertEqual(m.xmm[1], with_low(nan))
            with self.subTest(mod=mod.__name__, op="edge"):
                # +inf vs 1e30 -> 1e30, denormal vs +0 -> +0.
                m = run(mod, CASE, {1: OLD, 2: with_low(0x7F800000),
                                    3: with_low(0x7149F2CA)})
                self.assertEqual(m.xmm[1], with_low(0x7149F2CA))
                m = run(mod, CASE, {1: OLD, 2: with_low(0x00000001),
                                    3: with_low(0x00000000)})
                self.assertEqual(m.xmm[1], with_low(0x00000000))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEA, 0x5D, 0xCB],
                        {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2A, 0x5D, 0xCB],
                        {9: OLD, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory second source is 4 bytes: garbage
                # above the f32 in memory is not read into
                # the result; upper lanes from first source.
                m = run(mod, [0xC5, 0xEA, 0x5D, 0x48, 0x10],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1010: packf([0x40200000, 0x99999999,
                                        0x88888888, 0x77777777])})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xEA, 0x5D, 0x48, 0xF0],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x0FF0: packf([0x40200000, 0x99999999,
                                        0x88888888, 0x77777777])})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vminss xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xEA, 0x5D, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vminss xmm3, xmm2, xmm3: upper from src1
                # (xmm2) even though dest was src2.
                m = run(mod, [0xC5, 0xEA, 0x5D, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="same-source"):
                # vminss xmm1, xmm2, xmm2 with NaN low:
                # second operand (same reg) bit-exact.
                m = run(mod, [0xC5, 0xEA, 0x5D, 0xCA],
                        {1: OLD, 2: with_low(0x7FC00001)})
                self.assertEqual(m.xmm[1], with_low(0x7FC00001))


if __name__ == "__main__":
    unittest.main()
