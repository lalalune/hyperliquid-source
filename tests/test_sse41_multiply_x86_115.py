import pathlib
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
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.memory = FakeMemory()
    m.unsupported_flags = set()
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class Sse41MultiplyTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x40, 0xC1])
        self.assertEqual((ins.op, ins.width), ("pmulld", 16))
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x28, 0xC1])
        self.assertEqual((ins.op, ins.width), ("pmuldq", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x40, 0xC1])

    def test_pmulld_truncates_to_32_bits(self):
        # 0x10000 * 0x10000 = 0x1_0000_0000 -> low dword 0
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x40, 0xC1],
                {0: pack([0x10000, 3], 4), 1: pack([0x10000, 4], 4)})
        self.assertEqual(m.xmm[0], pack([0, 12], 4))

    def test_pmulld_treats_lanes_as_unsigned_low_bits(self):
        # -1 * -1 = 1 either way; the low 32 bits of the product are the same
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x40, 0xC1],
                {0: pack([0xFFFFFFFF], 4), 1: pack([0xFFFFFFFF], 4)})
        self.assertEqual(m.xmm[0], pack([1], 4))

    def test_pmuldq_is_signed_and_widens(self):
        # lane 0: -2 * 3 = -6 -> 0xFFFFFFFFFFFFFFFA; lane 1: 2 * 3 = 6
        left = pack([0xFFFFFFFE], 4) | pack([2], 4) << 64
        right = pack([3], 4) | pack([3], 4) << 64
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x28, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFA | (6 << 64))

    def test_pmuldq_ignores_the_high_dword_of_each_qword(self):
        left = pack([7, 0xFFFFFFFF], 4)
        right = pack([6, 0xFFFFFFFF], 4)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x28, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], 42)


if __name__ == "__main__":
    unittest.main()
