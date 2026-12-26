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


class PmaddubswTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1])
        self.assertEqual((ins.op, ins.width), ("pmaddubsw", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x04, 0xC1])

    def test_pairs_are_summed_into_words(self):
        # (1 * 10) + (2 * 20) = 50 in word 0; (3 * 30) + (4 * 40) = 250
        left = pack([1, 2, 3, 4], 1)
        right = pack([10, 20, 30, 40], 1)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([50, 250], 2))

    def test_destination_bytes_are_signed(self):
        # 0xFF is -1: (-1 * 10) + (2 * 20) = 30
        left = pack([0xFF, 2], 1)
        right = pack([10, 20], 1)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([30], 2))

    def test_source_bytes_are_unsigned(self):
        # 0xFF is 255: (1 * 255) + (1 * 255) = 510
        left = pack([1, 1], 1)
        right = pack([0xFF, 0xFF], 1)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([510], 2))

    def test_saturates_both_ends(self):
        # 0x80 (-128) * 0xFF (255) * 2 = -65280 -> saturates to -32768
        left = pack([0x80, 0x80], 1)
        right = pack([0xFF, 0xFF], 1)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([0x8000], 2))
        # 0x7F (127) * 0xFF (255) * 2 = 64770 -> saturates to 32767
        left = pack([0x7F, 0x7F], 1)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x04, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([0x7FFF], 2))


if __name__ == "__main__":
    unittest.main()
