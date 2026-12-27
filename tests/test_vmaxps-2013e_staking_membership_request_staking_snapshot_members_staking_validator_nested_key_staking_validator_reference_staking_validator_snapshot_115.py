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


# vmaxps xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xE8, 0x5F, 0xCB]


def packf(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(lanes))


# Native AVX vectors (bit patterns, lane 0 first).
# S1 = 1.5, 3.5, +inf, -0 ; S2 = 2.5, -1.0, 1e30, +0
S1 = packf([0x3FC00000, 0x40600000, 0x7F800000, 0x80000000])
S2 = packf([0x40200000, 0xBF800000, 0x7149F2CA, 0x00000000])
EXPECT = packf([0x40200000, 0x40600000, 0x7F800000, 0x00000000])
# NaN lanes: qNaN payload, sNaN payload, negative qNaN, zeros.
NA = packf([0x7FC00001, 0x3F800000, 0xFFC12345, 0x00000000])
NB = packf([0x3F800000, 0x7F800001, 0x40000000, 0x80000000])
EXPECT_NAN = packf([0x3F800000, 0x7F800001, 0x40000000, 0x80000000])
EXPECT_NAN_R = packf([0x7FC00001, 0x3F800000, 0xFFC12345, 0x00000000])
# Denormals, -inf, largest finite vs +inf.
EA = packf([0x00000001, 0xFF800000, 0x80000001, 0x7F7FFFFF])
EB = packf([0x00000000, 0xBF800000, 0x80000000, 0x7F800000])
EXPECT_EDGE = packf([0x00000001, 0xBF800000, 0x80000000, 0x7F800000])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmaxps", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x68, 0x5F, 0xCB],
                            [0xC4, 0xE1, 0xE8, 0x5F, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vmaxps", ("x", 1), ("x", 3), 2, 5))
                # vmaxps xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x28, 0x5F, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vmaxps xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xE8, 0x5F, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vmaxps", ("x", 1), "m", 16, 2, 5))
                # vmaxps xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xE8, 0x5F, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp 66/F3/F2 (C5 and C4),
                # m-mmmm 0F38/0F3A/none, opcode 5D vminps
                # and 58 vaddps, legacy 66/F3 prefix or
                # REX before VEX, and the EVEX form are
                # rejected.
                for raw in ([0xC5, 0xEC, 0x5F, 0xCB],
                            [0xC5, 0xE9, 0x5F, 0xCB],
                            [0xC5, 0xEA, 0x5F, 0xCB],
                            [0xC5, 0xEB, 0x5F, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5F, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x5F, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x5F, 0xCB],
                            [0xC4, 0xE2, 0x68, 0x5F, 0xCB],
                            [0xC4, 0xE3, 0x68, 0x5F, 0xCB],
                            [0xC4, 0xE0, 0x68, 0x5F, 0xCB],
                            [0xC5, 0xE8, 0x5D, 0xCB],
                            [0xC5, 0xE8, 0x58, 0xCB],
                            [0x66, 0xC5, 0xE8, 0x5F, 0xCB],
                            [0xF3, 0xC5, 0xE8, 0x5F, 0xCB],
                            [0x48, 0xC5, 0xE8, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x5F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: greater lane wins; the
                # -0/+0 lane takes the second operand (+0).
                m = run(mod, CASE, {1: S2, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="reg-reversed"):
                # Reversed: +0/-0 lane now takes -0.
                m = run(mod, CASE, {2: S2, 3: S1})
                self.assertEqual(m.xmm[1], EXPECT | (0x80000000 << 96))
            with self.subTest(mod=mod.__name__, op="nan"):
                # NaN in first source loses; NaN in second
                # source is returned bit-exactly (payload
                # and sign preserved, sNaN not quieted).
                m = run(mod, CASE, {2: NA, 3: NB})
                self.assertEqual(m.xmm[1], EXPECT_NAN)
                m = run(mod, CASE, {2: NB, 3: NA})
                self.assertEqual(m.xmm[1], EXPECT_NAN_R)
            with self.subTest(mod=mod.__name__, op="edge"):
                m = run(mod, CASE, {2: EA, 3: EB})
                self.assertEqual(m.xmm[1], EXPECT_EDGE)
                m = run(mod, CASE, {2: EB, 3: EA})
                self.assertEqual(m.xmm[1], EXPECT_EDGE)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xE8, 0x5F, 0xCB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x28, 0x5F, 0xCB],
                        {10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xE8, 0x5F, 0x48, 0x10],
                        {2: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xE8, 0x5F, 0x48, 0xF0],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vmaxps xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x5F, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vmaxps xmm3, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x5F, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="same-source"):
                # vmaxps xmm1, xmm2, xmm2: second operand
                # returned bit-exactly, NaN payloads kept.
                m = run(mod, [0xC5, 0xE8, 0x5F, 0xCA], {2: NA})
                self.assertEqual(m.xmm[1], NA)


if __name__ == "__main__":
    unittest.main()
