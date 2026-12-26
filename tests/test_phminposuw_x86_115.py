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


class PhminposuwTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x41, 0xC1])
        self.assertEqual((ins.op, ins.width), ("phminposuw", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x41, 0xC1])

    def test_value_and_index_of_the_source(self):
        # destination is ignored: the minimum comes from the source operand
        source = pack([9, 3, 7, 100, 500, 1, 4, 6], 2)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x41, 0xC1],
                {0: pack([0, 2000, 0, 0, 0, 0, 0, 0], 2), 1: source})
        self.assertEqual(m.xmm[0], 1 | (5 << 16))

    def test_ties_take_the_lowest_index(self):
        source = pack([8, 4, 4, 4, 4, 4, 4, 4], 2)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x41, 0xC1], {0: 0, 1: source})
        self.assertEqual(m.xmm[0], 4 | (1 << 16))

    def test_zero_minimum_and_zero_high_words(self):
        source = pack([0, 0xFFFF], 2)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x41, 0xC1], {0: 0, 1: source})
        self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
