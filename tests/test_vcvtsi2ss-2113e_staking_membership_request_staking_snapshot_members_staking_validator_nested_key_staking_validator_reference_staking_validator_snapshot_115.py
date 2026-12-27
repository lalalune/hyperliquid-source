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


# vcvtsi2ss xmm1, xmm2, eax (canonical 2-byte VEX, W=0)
CASE = [0xC5, 0xEA, 0x2A, 0xC8]
# vcvtsi2ss xmm1, xmm2, rax (3-byte VEX, W=1)
CASE64 = [0xC4, 0xE1, 0xEA, 0x2A, 0xC8]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Scalar semantics: dest low dword is the signed integer
# source converted to f32 and dest bits 127:32 come from
# src1, not from the old dest.  Old dest upper is a
# sentinel and src1 low dword is garbage; neither may
# appear in the result (native vectors).
UPPER = [0x11223344, 0x55667788, 0x99AABBCC]
SENTINEL = pack32([0x11111111, 0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5])
S1 = pack32([0xDEADBEEF] + UPPER)


def expect(low):
    return pack32([low] + UPPER)


# (signed int32 source, dest low) native vectors: zero,
# signs, exact powers, round-to-nearest-even ties at
# 2^24+1 (down to even) and 2^24+3 (up to even), ties at
# 2^30+64 (down) and 2^30+96 (up), INT_MAX rounding up to
# 2^31, INT_MIN exact.
VECTORS32 = [
    (0, 0x00000000),
    (1, 0x3F800000),
    (-1, 0xBF800000),
    (42, 0x42280000),
    (-42, 0xC2280000),
    (16777216, 0x4B800000),
    (16777217, 0x4B800000),
    (16777218, 0x4B800001),
    (16777219, 0x4B800002),
    (-16777217, 0xCB800000),
    (2147483647, 0x4F000000),
    (-2147483648, 0xCF000000),
    (123456789, 0x4CEB79A3),
    (-123456789, 0xCCEB79A3),
    ((1 << 30) + 64, 0x4E800000),
    ((1 << 30) + 96, 0x4E800001),
    (-12345, 0xC640E400),
]
# (signed int64 source, dest low) native vectors: 2^32,
# 2^53+1, INT64_MAX rounding up to 2^63, INT64_MIN exact,
# a large odd value, ties at 2^62+2^38 (down to even) and
# 2^62+3*2^38 (up to even).
VECTORS64 = [
    (0, 0x00000000),
    (-1, 0xBF800000),
    (4294967296, 0x4F800000),
    (-4294967296, 0xCF800000),
    (9007199254740993, 0x5A000000),
    (9223372036854775807, 0x5F000000),
    (-9223372036854775808, 0xDF000000),
    (1234567890123456789, 0x5D891088),
    (-1234567890123456789, 0xDD891088),
    ((1 << 62) + (1 << 38), 0x5E800000),
    ((1 << 62) + (3 << 38), 0x5E800002),
    (-9876543210, 0xD0132C06),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vcvtsi2ss", ("x", 1), ("r", 0), 2, 4, 4))
                # 3-byte VEX form: W=0 is int32, W=1 is int64
                row = dec(mod, [0xC4, 0xE1, 0x6A, 0x2A, 0xC8])
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vcvtsi2ss", ("x", 1), ("r", 0), 2, 4, 5))
                row = dec(mod, CASE64)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vcvtsi2ss", ("x", 1), ("r", 0), 2, 8, 5))
                # vcvtsi2ss xmm9, xmm10, r11d and r11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2A, 0x2A, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("r", 11), 10, 4))
                row = dec(mod, [0xC4, 0x41, 0xAA, 0x2A, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("r", 11), 10, 8))
                # vcvtsi2ss xmm1, xmm2, dword [rax+16]
                row = dec(mod, [0xC5, 0xEA, 0x2A, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.width, row.size),
                                 ("vcvtsi2ss", ("x", 1), "m", 16, 2, 4, 5))
                # vcvtsi2ss xmm1, xmm2, qword [rax+16]
                row = dec(mod, [0xC4, 0xE1, 0xEA, 0x2A, 0x48, 0x10])
                self.assertEqual((row.b[0], row.b[4], row.width, row.size),
                                 ("m", 16, 8, 6))
                # vcvtsi2ss xmm1, xmm2, dword [rax-16]
                row = dec(mod, [0xC5, 0xEA, 0x2A, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4], row.width),
                                 ("m", -16, 4))
                # L=1, pp=none/66 and pp=F2 vcvtsi2sd (C5 and
                # C4), m-mmmm 0F38/0F3A/none, opcode 2C/2D,
                # legacy 66/F3 prefix or REX before VEX, and
                # the separate EVEX form are rejected.
                for raw in ([0xC5, 0xEE, 0x2A, 0xC8],
                            [0xC5, 0xE8, 0x2A, 0xC8],
                            [0xC5, 0xE9, 0x2A, 0xC8],
                            [0xC5, 0xEB, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x6E, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x68, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x69, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x6B, 0x2A, 0xC8],
                            [0xC4, 0xE2, 0x6A, 0x2A, 0xC8],
                            [0xC4, 0xE3, 0x6A, 0x2A, 0xC8],
                            [0xC4, 0xE0, 0x6A, 0x2A, 0xC8],
                            [0xC5, 0xEA, 0x2C, 0xC8],
                            [0xC5, 0xEA, 0x2D, 0xC8],
                            [0x66, 0xC5, 0xEA, 0x2A, 0xC8],
                            [0xF3, 0xC5, 0xEA, 0x2A, 0xC8],
                            [0x48, 0xC5, 0xEA, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for value, low in VECTORS32:
                with self.subTest(mod=mod.__name__, op="w0",
                                  value=value):
                    m = run(mod, CASE, {1: SENTINEL, 2: S1},
                            {0: value & 0xFFFFFFFF})
                    self.assertEqual(m.xmm[1], expect(low))
                    self.assertEqual(m.xmm[2], S1)
            for value, low in VECTORS64:
                with self.subTest(mod=mod.__name__, op="w1",
                                  value=value):
                    m = run(mod, CASE64, {1: SENTINEL, 2: S1},
                            {0: value & 0xFFFFFFFFFFFFFFFF})
                    self.assertEqual(m.xmm[1], expect(low))
            with self.subTest(mod=mod.__name__, op="w0-upper-garbage"):
                # W=0 reads only eax: upper half of rax is
                # ignored even when it would change the sign.
                m = run(mod, CASE, {1: SENTINEL, 2: S1},
                        {0: 0xFFFFFFFF0000002A})
                self.assertEqual(m.xmm[1], expect(0x42280000))
            with self.subTest(mod=mod.__name__, op="c4-w0"):
                m = run(mod, [0xC4, 0xE1, 0x6A, 0x2A, 0xC8],
                        {1: SENTINEL, 2: S1}, {0: 42})
                self.assertEqual(m.xmm[1], expect(0x42280000))
            with self.subTest(mod=mod.__name__, op="high-regs-w0"):
                m = run(mod, [0xC4, 0x41, 0x2A, 0x2A, 0xCB],
                        {9: SENTINEL, 10: S1}, {11: 0xFFFFFFFD})
                self.assertEqual(m.xmm[9], expect(0xC0400000))
            with self.subTest(mod=mod.__name__, op="high-regs-w1"):
                m = run(mod, [0xC4, 0x41, 0xAA, 0x2A, 0xCB],
                        {9: SENTINEL, 10: S1},
                        {11: (-9876543210) & 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[9], expect(0xD0132C06))
            with self.subTest(mod=mod.__name__, op="mem-w0"):
                # Only the low 4 memory bytes are the source;
                # bytes after them are 0xFF garbage.
                m = run(mod, [0xC5, 0xEA, 0x2A, 0x48, 0x10],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x1010: pack32([(-12345) & 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF,
                                         0xFFFFFFFF])})
                self.assertEqual(m.xmm[1], expect(0xC640E400))
            with self.subTest(mod=mod.__name__, op="mem-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEA, 0x2A, 0x48, 0x10],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x1010: (-9876543210) & 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[1], expect(0xD0132C06))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xEA, 0x2A, 0x48, 0xF0],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x0FF0: pack32([(-12345) & 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF,
                                         0xFFFFFFFF])})
                self.assertEqual(m.xmm[1], expect(0xC640E400))
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vcvtsi2ss xmm2, xmm2, eax
                m = run(mod, [0xC5, 0xEA, 0x2A, 0xD0],
                        {2: S1}, {0: 7})
                self.assertEqual(m.xmm[2], expect(0x40E00000))


if __name__ == "__main__":
    unittest.main()
