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


# vcvtsi2sd xmm1, xmm2, eax (canonical 2-byte VEX, W0)
CASE = [0xC5, 0xEB, 0x2A, 0xC8]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


UPPER = 0x1122334455667788
OLD_UPPER = 0xAABBCCDDEEFF0011
S1 = packd(bits(5.5), UPPER)
NEG_ONE = 0xBFF0000000000000
EXPECT = packd(NEG_ONE, UPPER)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), ("r", 0), 2, 4, 4))
                # 3-byte VEX form: W0 int32 and W1 int64
                row = dec(mod, [0xC4, 0xE1, 0x6B, 0x2A, 0xC8])
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), ("r", 0), 2, 5, 4))
                row = dec(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0xC8])
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), ("r", 0), 2, 5, 8))
                # vcvtsi2sd xmm9, xmm10, r11d / r11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2B, 0x2A, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("r", 11), 10, 4))
                row = dec(mod, [0xC4, 0x41, 0xAB, 0x2A, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("r", 11), 10, 8))
                # vcvtsi2sd xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xEB, 0x2A, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), "m", 16, 2, 5, 4))
                # W1 memory form
                row = dec(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0x48, 0x10])
                self.assertEqual((row.b[0], row.b[4], row.width),
                                 ("m", 16, 8))
                # vcvtsi2sd xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xEB, 0x2A, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none/66 (invalid)/F3 (vcvtsi2ss)
                # in C5 and C4 forms, m-mmmm 0F38/0F3A/none,
                # opcode 2C vcvttsd2si, legacy 66/F3 prefix
                # or REX before VEX, and the EVEX form are
                # rejected.
                for raw in ([0xC5, 0xEF, 0x2A, 0xC8],
                            [0xC5, 0xE8, 0x2A, 0xC8],
                            [0xC5, 0xE9, 0x2A, 0xC8],
                            [0xC5, 0xEA, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x68, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x69, 0x2A, 0xC8],
                            [0xC4, 0xE1, 0x6A, 0x2A, 0xC8],
                            [0xC4, 0xE2, 0x6B, 0x2A, 0xC8],
                            [0xC4, 0xE3, 0x6B, 0x2A, 0xC8],
                            [0xC4, 0xE0, 0x6B, 0x2A, 0xC8],
                            [0xC5, 0xEB, 0x2C, 0xC8],
                            [0x66, 0xC5, 0xEB, 0x2A, 0xC8],
                            [0xF3, 0xC5, 0xEB, 0x2A, 0xC8],
                            [0x48, 0xC5, 0xEB, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg-w0"):
                # Native: eax=-1 (upper rax bits ignored in
                # W0) converts to -1.0 in bits 63:0, bits
                # 127:64 copied from src1, not old dest.
                m = run(mod, CASE,
                        {1: packd(bits(99.0), OLD_UPPER), 2: S1},
                        {0: 0x12345678FFFFFFFF})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
            with self.subTest(mod=mod.__name__, op="w0-extremes"):
                for eax, expect in ((0x80000000, 0xC1E0000000000000),
                                    (0x7FFFFFFF, 0x41DFFFFFFFC00000),
                                    (0, 0), (1, 0x3FF0000000000000)):
                    m = run(mod, CASE, {1: packd(0, OLD_UPPER), 2: S1},
                            {0: eax})
                    self.assertEqual(m.xmm[1], packd(expect, UPPER))
            with self.subTest(mod=mod.__name__, op="c4-w0-w1"):
                m = run(mod, [0xC4, 0xE1, 0x6B, 0x2A, 0xC8],
                        {1: packd(0, OLD_UPPER), 2: S1},
                        {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0xC8],
                        {1: packd(0, OLD_UPPER), 2: S1},
                        {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="w1-extremes"):
                # INT64_MIN exact, INT64_MAX rounds up to
                # 2**63 (native vectors).
                for rax, expect in ((0x8000000000000000,
                                     0xC3E0000000000000),
                                    (0x7FFFFFFFFFFFFFFF,
                                     0x43E0000000000000)):
                    m = run(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0xC8],
                            {1: packd(0, OLD_UPPER), 2: S1}, {0: rax})
                    self.assertEqual(m.xmm[1], packd(expect, UPPER))
            with self.subTest(mod=mod.__name__, op="rounding"):
                # Round-to-nearest-even ties at 2**53
                # (native): +1 rounds down to even, +3 up.
                for rax, expect in (((1 << 53) + 1, 0x4340000000000000),
                                    ((1 << 53) + 3, 0x4340000000000002),
                                    ((1 << 53) - 1, 0x433FFFFFFFFFFFFF),
                                    ((-(1 << 53) - 1) & 0xFFFFFFFFFFFFFFFF,
                                     0xC340000000000000)):
                    m = run(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0xC8],
                            {1: packd(0, OLD_UPPER), 2: S1}, {0: rax})
                    self.assertEqual(m.xmm[1], packd(expect, UPPER))
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2B, 0x2A, 0xCB],
                        {9: packd(0, OLD_UPPER), 10: S1},
                        {11: 0xFFFFFFFF})
                self.assertEqual(m.xmm[9], EXPECT)
                m = run(mod, [0xC4, 0x41, 0xAB, 0x2A, 0xCB],
                        {9: packd(0, OLD_UPPER), 10: S1},
                        {11: 0x8000000000000000})
                self.assertEqual(m.xmm[9],
                                 packd(0xC3E0000000000000, UPPER))
            with self.subTest(mod=mod.__name__, op="mem-w0"):
                # Memory source reads only 4 bytes in W0;
                # bytes above are not read, upper from src1.
                m = run(mod, [0xC5, 0xEB, 0x2A, 0x48, 0x10],
                        {1: packd(0, OLD_UPPER), 2: S1}, {0: 0x1000},
                        {0x1010: packd(0x12345678FFFFFFFF,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x2A, 0x48, 0x10],
                        {1: packd(0, OLD_UPPER), 2: S1}, {0: 0x1000},
                        {0x1010: packd(0x8000000000000000,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1],
                                 packd(0xC3E0000000000000, UPPER))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xEB, 0x2A, 0x48, 0xF0],
                        {1: packd(0, OLD_UPPER), 2: S1}, {0: 0x1000},
                        {0x0FF0: packd(0x12345678FFFFFFFF,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vcvtsi2sd xmm2, xmm2, eax with eax=-3
                m = run(mod, [0xC5, 0xEB, 0x2A, 0xD0], {2: S1},
                        {0: 0xFFFFFFFD})
                self.assertEqual(m.xmm[2],
                                 packd(0xC008000000000000, UPPER))


if __name__ == "__main__":
    unittest.main()
