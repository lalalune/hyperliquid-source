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


class PackusdwTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x2B, 0xC1])
        self.assertEqual((ins.op, ins.width), ("packusdw", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x2B, 0xC1])

    def test_packs_destination_then_source(self):
        left = pack([1, 2, 3, 4], 4)
        right = pack([5, 6, 7, 8], 4)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x2B, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([1, 2, 3, 4, 5, 6, 7, 8], 2))

    def test_saturates_to_unsigned_words(self):
        # -1 (0xFFFFFFFF) -> 0; 0x1_0000 -> 0xFFFF; 0xFFFF stays
        left = pack([0xFFFFFFFF, 0x10000, 0xFFFF, 0x80000000], 4)
        right = pack([0, 0, 0, 0], 4)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x2B, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([0, 0xFFFF, 0xFFFF, 0], 2))

    def test_high_half_comes_from_the_source(self):
        left = 0
        right = pack([0, 0, 0, 42], 4)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x2B, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([0, 0, 0, 0, 0, 0, 0, 42], 2))


if __name__ == "__main__":
    unittest.main()
