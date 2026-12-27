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


# vminps xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xE8, 0x5D, 0xCB]


def packf(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Native-verified lanes (bit patterns):
# S1=[1.0, 4.0, qNaN, +0], S2=[2.0, 3.0, 1.0, -0]
# -> [1.0, 3.0, 1.0, -0]: src1 NaN yields src2,
# +0/-0 tie yields src2 (-0).
S1 = packf([0x3F800000, 0x40800000, 0x7FC00001, 0x00000000])
S2 = packf([0x40000000, 0x40400000, 0x3F800000, 0x80000000])
EXPECT = packf([0x3F800000, 0x40400000, 0x3F800000, 0x80000000])
# Swapped: src2 NaN propagates bit-exact, -0/+0
# tie yields src2 (+0).
T1 = packf([0x40000000, 0x40400000, 0x3F800000, 0x80000000])
T2 = packf([0x3F800000, 0x40800000, 0x7FC00001, 0x00000000])
EXPECT2 = packf([0x3F800000, 0x40400000, 0x7FC00001, 0x00000000])
# Infinities / negative / denormal vs +0.
U1 = packf([0x7F800000, 0xFF800000, 0xBFC00000, 0x00000001])
U2 = packf([0x7F7FFFFF, 0xBF800000, 0xBF800000, 0x00000000])
EXPECT3 = packf([0x7F7FFFFF, 0xFF800000, 0xBFC00000, 0x00000000])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vminps", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x68, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0xE8, 0x5D, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vminps", ("x", 1), ("x", 3), 2, 5))
                # vminps xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x28, 0x5D, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vminps xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xE8, 0x5D, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vminps", ("x", 1), "m", 16, 2, 5))
                # vminps xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xE8, 0x5D, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp 66/F3/F2 (C5 and C4),
                # m-mmmm 0F38/0F3A/none, opcode 5C vsubps,
                # 5E vdivps and 5F vmaxps, legacy 66/F3
                # prefix or REX before VEX, and the EVEX
                # form are rejected.
                for raw in ([0xC5, 0xEC, 0x5D, 0xCB],
                            [0xC5, 0xE9, 0x5D, 0xCB],
                            [0xC5, 0xEA, 0x5D, 0xCB],
                            [0xC5, 0xEB, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x5D, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x5D, 0xCB],
                            [0xC4, 0xE2, 0x68, 0x5D, 0xCB],
                            [0xC4, 0xE3, 0x68, 0x5D, 0xCB],
                            [0xC4, 0xE0, 0x68, 0x5D, 0xCB],
                            [0xC5, 0xE8, 0x5C, 0xCB],
                            [0xC5, 0xE8, 0x5E, 0xCB],
                            [0xC5, 0xE8, 0x5F, 0xCB],
                            [0x66, 0xC5, 0xE8, 0x5D, 0xCB],
                            [0xF3, 0xC5, 0xE8, 0x5D, 0xCB],
                            [0x48, 0xC5, 0xE8, 0x5D, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: packed f32 min;
                # src1 NaN and +0/-0 tie yield src2.
                m = run(mod, CASE, {1: S2, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xE8, 0x5D, 0xCB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x28, 0x5D, 0xCB],
                        {10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xE8, 0x5D, 0x48, 0x10],
                        {2: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xE8, 0x5D, 0x48, 0xF0],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vminps xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x5D, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vminps xmm3, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x5D, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="nan-src2"):
                # src2 qNaN propagates bit-exact;
                # -0/+0 tie yields src2 (+0).
                m = run(mod, CASE, {2: T1, 3: T2})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="inf-denormal"):
                m = run(mod, CASE, {2: U1, 3: U2})
                self.assertEqual(m.xmm[1], EXPECT3)
            with self.subTest(mod=mod.__name__, op="same-source"):
                # vminps xmm1, xmm2, xmm2: src2 wins
                # every lane, result equals S1.
                m = run(mod, [0xC5, 0xE8, 0x5D, 0xCA], {2: S1})
                self.assertEqual(m.xmm[1], S1)


if __name__ == "__main__":
    unittest.main()
