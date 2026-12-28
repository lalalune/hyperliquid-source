
import math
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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine



# masked vrsqrt14ss xmm1{k2}, xmm2, xmm3
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x0A | (z << 7), 0x4F, 0xCB]
HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x4F, 0xDC]  # xmm11{k7}, xmm10, xmm12
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0x4F, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0xC9]  # xmm1{k2}, xmm2, xmm1
SRC1 = (0x4640E400 << 96) | (0xC0E00000 << 64) | (0x43A68000 << 32) | 0xDEAD0001
UPPER = SRC1 & ~0xFFFFFFFF
OLD = 0xDEADBEEF | (0x99999999 << 32) | (0x88888888 << 64) | (0x77777777 << 96)


def f32(bits):
    return struct.unpack("<f", struct.pack("<I", bits))[0]


EXACT = [
    (0x3F800000, 0x3F800000), (0x40800000, 0x3F000000),
    (0x3E800000, 0x40000000), (0x44800000, 0x3D000000),
    (0x00000000, 0x7F800000), (0x80000000, 0xFF800000),
    (0x7F800000, 0x00000000), (0xFF800000, 0xFFC00000),
    (0xBF800000, 0xFFC00000), (0xC0800000, 0xFFC00000),
    (0x80000001, 0xFFC00000), (0xBF800001, 0xFFC00000),
    (0x7F800001, 0x7FC00001), (0xFFC00001, 0xFFC00001),
    (0x7FC00003, 0x7FC00003), (0xFF800001, 0xFFC00001),
]

# (src2 bits, native hardware dst bits) finite:
# model within 2^-14 of exact 1/sqrt and of native.
FINITE = [
    (0x40000000, 0x3F350280), (0x40400000, 0x3F13CC80),
    (0x3F000000, 0x3FB50280), (0x41200000, 0x3EA1E780),
    (0x42C80000, 0x3DCCCB80), (0x3DCCCCCD, 0x404A6300),
    (0x40E00000, 0x3EC18380), (0x7149F2CA, 0x26901E00),
    (0x0DA24260, 0x58636100), (0x47F12000, 0x3B3A8500),
    (0x3A83126F, 0x41FCFC80), (0x41000000, 0x3EB50280),
    (0x00000001, 0x64B50280), (0x007FFFFF, 0x5F000000),
    (0x00400000, 0x5F350280), (0x00800000, 0x5F000000),
    (0x7F7FFFFF, 0x1F800000), (0x3F800001, 0x3F7FFD00),
    (0x3F7FFFFF, 0x3F800000),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vrsqrt14ss", ("x", 1), ("x", 3),
                     2 | (2 << 4), 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | (2 << 4) | (1 << 7))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x4F, 0xCB])
                self.assertEqual(row.cc, 2 | (1 << 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 10 | (7 << 4)))
                for ll in (0x2A, 0x4A, 0xAA, 0xCA):  # LIG
                    row = dec(mod, [0x62, 0xF2, 0x6D, ll, 0x4F, 0xCB])
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 3)))
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x50, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xFA, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0x08],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0x48, 0x04],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src2, want in EXACT:
                    for raw, kval, low in (
                            (base(), 1, want),
                            (base(), 0, 0xDEADBEEF),
                            (base(z=1), 2, 0)):
                        m = run(mod, raw,
                                {2: SRC1,
                                 3: src2 | (0xABCDEF01 << 32),
                                 1: OLD}, k={2: kval})
                        self.assertEqual(m.xmm[1], UPPER | low,
                                         (hex(src2), kval))
                for src2, native_bits in FINITE:
                    m = run(mod, base(), {2: SRC1, 3: src2, 1: OLD},
                            k={2: 1})
                    self.assertEqual(m.xmm[1] & ~0xFFFFFFFF, UPPER)
                    got = f32(m.xmm[1] & 0xFFFFFFFF)
                    exact = 1.0 / math.sqrt(f32(src2))
                    self.assertLess(
                        abs(got - exact) / abs(exact), 2 ** -14)
                    native = f32(native_bits)
                    self.assertLess(
                        abs(got - native) / abs(native), 2 ** -13)
                    m = run(mod, base(), {2: SRC1, 3: src2, 1: OLD},
                            k={2: 0})
                    self.assertEqual(m.xmm[1], UPPER | 0xDEADBEEF)
                    m = run(mod, base(z=1), {2: SRC1, 3: src2, 1: OLD},
                            k={2: 0})
                    self.assertEqual(m.xmm[1], UPPER)
                # only writemask bit 0 matters
                for kval, low in ((0, 0xDEADBEEF), (2, 0xDEADBEEF),
                                  (0xFE, 0xDEADBEEF),
                                  (3, 0x3F800000), (0xFF, 0x3F800000)):
                    m = run(mod, base(), {2: SRC1, 3: 0x3F800000,
                                          1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1], UPPER | low, kval)
                    m = run(mod, base(z=1), {2: SRC1, 3: 0x3F800000,
                                             1: OLD}, k={2: kval})
                    self.assertEqual(
                        m.xmm[1],
                        UPPER | (low if kval & 1 else 0), kval)
                # L'L=01 executes as the same form
                m = run(mod, [0x62, 0xF2, 0x6D, 0x2A, 0x4F, 0xCB],
                        {2: SRC1, 3: 0x3F800000, 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x3F800000)
                m = run(mod, HIGH, {10: SRC1, 12: 0x00000000, 11: OLD},
                        k={7: 1})
                self.assertEqual(m.xmm[11], UPPER | 0x7F800000)
                m = run(mod, HIGH, {10: SRC1, 12: 0x00000000, 11: OLD},
                        k={7: 0})
                self.assertEqual(m.xmm[11], UPPER | 0xDEADBEEF)
                # dest aliasing src1 / src2: sources
                # and old dest read before dest
                # written, upper bits from src1
                m = run(mod, ALIAS1, {1: SRC1, 3: 0x40800000}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x3F000000)
                m = run(mod, ALIAS1, {1: SRC1, 3: 0x40800000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | 0xDEAD0001)
                m = run(mod, [0x62, 0xF2, 0x75, 0x8A, 0x4F, 0xCB],
                        {1: SRC1, 3: 0x40800000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
                m = run(mod, ALIAS2, {2: SRC1, 1: 0x40800000}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x3F000000)
                m = run(mod, ALIAS2, {2: SRC1, 1: 0x40800000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | 0x40800000)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8A, 0x4F, 0xC9],
                        {2: SRC1, 1: 0x40800000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)


if __name__ == "__main__":
    unittest.main()
