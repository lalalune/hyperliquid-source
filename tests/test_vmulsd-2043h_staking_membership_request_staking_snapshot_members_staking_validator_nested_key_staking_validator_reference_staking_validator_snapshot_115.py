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


# vmulsd xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xEB, 0x59, 0xCB]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


# Upper qword of the first source; the destination must
# take its upper qword from here, not from the old dest
# (preset to a different sentinel) or the second source.
SENTINEL = 0xDEADBEEFCAFEBABE
S1 = packd(bits(3.5), SENTINEL)
S2 = packd(bits(2.0), 0x2222222222222222)
EXPECT = packd(bits(7.0), SENTINEL)
OLD_DEST = packd(bits(9.0), 0x1111111111111111)
NEG_ZERO = 0x8000000000000000
POS_INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
INDEFINITE = 0xFFF8000000000000
MAX_F64 = 0x7FEFFFFFFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmulsd", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6B, 0x59, 0xCB],
                            [0xC4, 0xE1, 0xEB, 0x59, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vmulsd", ("x", 1), ("x", 3), 2, 5))
                # vmulsd xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2B, 0x59, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vmulsd xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xEB, 0x59, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vmulsd", ("x", 1), "m", 16, 2, 5))
                # vmulsd xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xEB, 0x59, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none (vmulps)/66
                # (vmulpd)/F3 (vmulss) (C5 and C4),
                # m-mmmm 0F38/0F3A/none, opcode 58
                # vaddsd and 5C vsubsd, legacy 66/F3
                # prefix or REX before VEX, and the
                # EVEX form are rejected.
                for raw in ([0xC5, 0xEF, 0x59, 0xCB],
                            [0xC5, 0xE8, 0x59, 0xCB],
                            [0xC5, 0xE9, 0x59, 0xCB],
                            [0xC5, 0xEA, 0x59, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x59, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x59, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x59, 0xCB],
                            [0xC4, 0xE2, 0x6B, 0x59, 0xCB],
                            [0xC4, 0xE3, 0x6B, 0x59, 0xCB],
                            [0xC4, 0xE0, 0x6B, 0x59, 0xCB],
                            [0xC5, 0xEB, 0x58, 0xCB],
                            [0xC5, 0xEB, 0x5C, 0xCB],
                            [0x66, 0xC5, 0xEB, 0x59, 0xCB],
                            [0xF3, 0xC5, 0xEB, 0x59, 0xCB],
                            [0x48, 0xC5, 0xEB, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x59, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg-upper-src1"):
                # Native vector: 3.5*2.0=7.0 in the low
                # qword; the upper qword is the first
                # source sentinel, not the old dest
                # sentinel or the second source upper.
                m = run(mod, CASE, {1: OLD_DEST, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x59, 0xCB],
                        {1: OLD_DEST, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2B, 0x59, 0xCB],
                        {9: OLD_DEST, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory second source is 8 bytes: the
                # qword above it in memory is garbage
                # and must not affect the result.
                m = run(mod, [0xC5, 0xEB, 0x59, 0x48, 0x10],
                        {1: OLD_DEST, 2: S1}, {0: 0x1000},
                        {0x1010: packd(bits(2.0),
                                       0x9999999999999999)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xEB, 0x59, 0x48, 0xF0],
                        {1: OLD_DEST, 2: S1}, {0: 0x1000},
                        {0x0FF0: packd(bits(2.0),
                                       0x9999999999999999)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vmulsd xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xEB, 0x59, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vmulsd xmm3, xmm2, xmm3: upper still
                # comes from the first source.
                m = run(mod, [0xC5, 0xEB, 0x59, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="nan-src1-first"):
                # SNaN first source quieted, wins over
                # the QNaN second source (native).
                m = run(mod, CASE,
                        {1: OLD_DEST,
                         2: packd(0x7FF4000000000001, SENTINEL),
                         3: packd(0x7FF8000000000002, 0)})
                self.assertEqual(m.xmm[1],
                                 packd(0x7FFC000000000001,
                                       SENTINEL))
            with self.subTest(mod=mod.__name__, op="nan-src2"):
                # SNaN second source quieted (native).
                m = run(mod, CASE,
                        {1: OLD_DEST,
                         2: packd(bits(1.0), SENTINEL),
                         3: packd(0xFFF4000000000003, 0)})
                self.assertEqual(m.xmm[1],
                                 packd(0xFFFC000000000003,
                                       SENTINEL))
            with self.subTest(mod=mod.__name__, op="inf-times-zero"):
                # +inf*+0 and -inf*-0 both give the
                # indefinite QNaN (native).
                for left, right in ((POS_INF, 0),
                                    (NEG_INF, NEG_ZERO)):
                    m = run(mod, CASE,
                            {1: OLD_DEST,
                             2: packd(left, SENTINEL),
                             3: packd(right, 0)})
                    self.assertEqual(m.xmm[1],
                                     packd(INDEFINITE,
                                           SENTINEL))
            with self.subTest(mod=mod.__name__, op="overflow"):
                # Overflow gives signed inf (native).
                for left, expect in ((MAX_F64, POS_INF),
                                     (MAX_F64 | NEG_ZERO,
                                      NEG_INF)):
                    m = run(mod, CASE,
                            {1: OLD_DEST,
                             2: packd(left, SENTINEL),
                             3: packd(bits(2.0), 0)})
                    self.assertEqual(m.xmm[1],
                                     packd(expect, SENTINEL))
            with self.subTest(mod=mod.__name__, op="signed-zeros"):
                # -0*2=-0, -0*-2=+0, +0*-2=-0 (native).
                for left, right, expect in (
                        (NEG_ZERO, bits(2.0), NEG_ZERO),
                        (NEG_ZERO, bits(-2.0), 0),
                        (0, bits(-2.0), NEG_ZERO)):
                    m = run(mod, CASE,
                            {1: OLD_DEST,
                             2: packd(left, SENTINEL),
                             3: packd(right, 0)})
                    self.assertEqual(m.xmm[1],
                                     packd(expect, SENTINEL))


if __name__ == "__main__":
    unittest.main()
