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


class PmulhrswTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1])
        self.assertEqual((ins.op, ins.width), ("pmulhrsw", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x0B, 0xC1])

    def test_half_scale_product(self):
        # 0x4000 * 0x4000 = 0x40000000; >> 14 = 0x4000; (x + 1) >> 1 = 0x2000
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1],
                {0: pack([0x4000], 2), 1: pack([0x4000], 2)})
        self.assertEqual(m.xmm[0], pack([0x2000], 2))

    def test_min_negative_squares_back_to_min(self):
        # -32768 * -32768 = 2**30; >> 14 = 65536; (x + 1) >> 1 = 32768 -> 0x8000
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1],
                {0: pack([0x8000], 2), 1: pack([0x8000], 2)})
        self.assertEqual(m.xmm[0], pack([0x8000], 2))

    def test_rounding_matches_intel_formula(self):
        # 3 * 0x4000 = 0xC000; >> 14 = 3; (3 + 1) >> 1 = 2
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1],
                {0: pack([3], 2), 1: pack([0x4000], 2)})
        self.assertEqual(m.xmm[0], pack([2], 2))
        # -3 * 0x4000 = -0xC000; >> 14 = -3; (-3 + 1) >> 1 = -1 -> 0xFFFF
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1],
                {0: pack([0xFFFD], 2), 1: pack([0x4000], 2)})
        self.assertEqual(m.xmm[0], pack([0xFFFF], 2))

    def test_every_lane_updated(self):
        left = pack([0x4000, 3, 0x8000, 0], 2)
        right = pack([0x4000, 0x4000, 0x8000, 0x7FFF], 2)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x0B, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], pack([0x2000, 2, 0x8000, 0], 2))


if __name__ == "__main__":
    unittest.main()
