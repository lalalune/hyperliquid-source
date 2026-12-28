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



# vrcp14ss xmm1, xmm2, xmm3
BASE = [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xCB]
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x4D, 0xDC]  # xmm11, xmm10, xmm12
ALIAS1 = [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xD3]  # xmm2, xmm2, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xDB]  # xmm3, xmm2, xmm3
UPPER = [0xAAAAAAAA, 0x11111111, 0x22222222, 0x33333333]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def f32(bits):
    return struct.unpack("<f", struct.pack("<I", bits))[0]


# (src2 low bits, exact native low result); upper
# lanes always copied from src1.
EXACT = [
    (0x3F800000, 0x3F800000), (0x40000000, 0x3F000000),
    (0xC0800000, 0xBE800000), (0x3F000000, 0x40000000),
    (0x44800000, 0x3A800000), (0x00000000, 0x7F800000),
    (0x80000000, 0xFF800000), (0x7F800000, 0x00000000),
    (0xFF800000, 0x80000000), (0x7F800001, 0x7FC00001),
    (0xFFC00001, 0xFFC00001), (0x7FC00003, 0x7FC00003),
    (0xFF800001, 0xFFC00001), (0x00000001, 0x7F800000),
    (0x80000001, 0xFF800000), (0x7F7FFFFF, 0x00200000),
    (0xFF7FFFFF, 0x80200000),
]

# (src2 low bits, native hardware dst low bits)
# finite: model within 2^-14 relative of both the
# exact reciprocal and the native approximation.
FINITE = [
    (0x40400000, 0x3EAAAA80), (0x3FC00000, 0x3F2AAA80),
    (0x41200000, 0x3DCCCB80), (0x3DCCCCCD, 0x41200080),
    (0x42C80000, 0x3C23D680), (0x40E00000, 0x3E124880),
    (0x007FFFFF, 0x7E800000), (0x00400000, 0x7F000000),
    (0x00800000, 0x7E800000), (0x0DA24260, 0x7149F280),
    (0x3F800001, 0x3F7FFE00), (0x3F7FFFFF, 0x3F800000),
    (0x7149F2CA, 0x0DA24200),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vrcp14ss", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 10))
                # L'L=01/10 accepted (LIG)
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF2, 0x6D, p2,
                                    0x4D, 0xCB])
                    self.assertEqual((row.op, row.cc),
                                     ("vrcp14ss", 2))
                # writemask, z, EVEX.b, L'L=11, V'=0,
                # pp none/F3/F2, W=1 (vrcp14sd),
                # m-mmmm 00/0F/0F3A, opcode 4C/4E/4F,
                # dest/src1/src2 above xmm15, memory
                # source, EVEX.U=0, legacy/REX
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4F, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0x09],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4D, 0x49, 0x04],
                            [0x62, 0xF2, 0x6D, 0x18, 0x4D, 0x09],
                            [0x62, 0xF2, 0x69, 0x08, 0x4D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src_bits, want_low in EXACT:
                    m = run(mod, BASE,
                            {2: pack_bits(UPPER),
                             3: pack_bits([src_bits, 0x44444444,
                                           0x55555555,
                                           0x66666666]),
                             1: (1 << 128) - 1})
                    self.assertEqual(
                        m.xmm[1],
                        pack_bits([want_low] + UPPER[1:]))
                for src_bits, native_bits in FINITE:
                    m = run(mod, BASE,
                            {2: pack_bits(UPPER),
                             3: pack_bits([src_bits] * 4)})
                    self.assertEqual(
                        m.xmm[1] >> 32,
                        pack_bits(UPPER) >> 32)
                    got = f32(m.xmm[1] & 0xFFFFFFFF)
                    exact = 1.0 / f32(src_bits)
                    self.assertLess(
                        abs(got - exact) / abs(exact), 2 ** -14)
                    native = f32(native_bits)
                    self.assertLess(
                        abs(got - native) / abs(native),
                        2 ** -13)
                # src1 low lane ignored (SNaN there)
                m = run(mod, BASE,
                        {2: pack_bits([0x7F800001] + UPPER[1:]),
                         3: pack_bits([0x40000000] * 4)})
                self.assertEqual(
                    m.xmm[1],
                    pack_bits([0x3F000000] + UPPER[1:]))
                # high registers, L'L=01/10 same result
                m = run(mod, HIGH,
                        {10: pack_bits(UPPER),
                         12: pack_bits([0x00000000] * 4)})
                self.assertEqual(
                    m.xmm[11],
                    pack_bits([0x7F800000] + UPPER[1:]))
                for p2 in (0x28, 0x48):
                    m = run(mod, [0x62, 0xF2, 0x6D, p2,
                                  0x4D, 0xCB],
                            {2: pack_bits(UPPER),
                             3: pack_bits([0x40000000] * 4)})
                    self.assertEqual(
                        m.xmm[1],
                        pack_bits([0x3F000000] + UPPER[1:]))
                # dest aliasing src1 / src2
                m = run(mod, ALIAS1,
                        {2: pack_bits(UPPER),
                         3: pack_bits([0x40000000] * 4)})
                self.assertEqual(
                    m.xmm[2],
                    pack_bits([0x3F000000] + UPPER[1:]))
                m = run(mod, ALIAS2,
                        {2: pack_bits(UPPER),
                         3: pack_bits([0x40000000] * 4)})
                self.assertEqual(
                    m.xmm[3],
                    pack_bits([0x3F000000] + UPPER[1:]))


if __name__ == "__main__":
    unittest.main()
