import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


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
        return self.read(addr, count)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.unsupported_flags = set()
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def d(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def unpack_d(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def f(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def unpack_f(bits):
    return struct.unpack("<f", struct.pack("<I", bits))[0]


class AddSubTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0xD0, 0xC1]).op, "addsubpd")
        self.assertEqual(dec(x86_115, [0xF2, 0x0F, 0xD0, 0xC1]).op, "addsubps")
        # no prefix (or 66 with F2 together) is not a valid form
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xD0, 0xC1])

    def test_addsubpd_subtracts_low_and_adds_high(self):
        left = d(10.0) | d(3.0) << 64
        right = d(4.0) | d(2.0) << 64
        m = run(x86_115, [0x66, 0x0F, 0xD0, 0xC1], {0: left, 1: right})
        self.assertAlmostEqual(unpack_d(m.xmm[0] & x86_115.MASK[8]), 6.0)
        self.assertAlmostEqual(unpack_d(m.xmm[0] >> 64), 5.0)

    def test_addsubps_alternates_sub_and_add(self):
        left = f(10.0) | f(3.0) << 32 | f(1.0) << 64 | f(8.0) << 96
        right = f(4.0) | f(2.0) << 32 | f(0.5) << 64 | f(1.0) << 96
        m = run(x86_115, [0xF2, 0x0F, 0xD0, 0xC1], {0: left, 1: right})
        lanes = [(m.xmm[0] >> (32 * i)) & x86_115.MASK[4] for i in range(4)]
        self.assertEqual([unpack_f(v) for v in lanes], [6.0, 5.0, 0.5, 9.0])

    def test_nan_operand_is_quieted(self):
        # signalling NaN in the high lane stays NaN, quieted, and only the
        # even (subtract) lane is touched by the operand itself
        signalling = 0x7F800001  # single sNaN
        left = f(1.0) | signalling << 32
        right = f(1.0) | f(1.0) << 32
        m = run(x86_115, [0xF2, 0x0F, 0xD0, 0xC1], {0: left, 1: right})
        high = (m.xmm[0] >> 32) & x86_115.MASK[4]
        self.assertEqual(high, signalling | (1 << 22))
        self.assertEqual(unpack_f(m.xmm[0] & x86_115.MASK[4]), 0.0)


if __name__ == "__main__":
    unittest.main()
