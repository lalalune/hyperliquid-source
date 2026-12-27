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
    m.unsupported_flags = set(["stale"])
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


PSADBW = [0x66, 0x0F, 0xF6, 0xD1]


class PsadbwTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PSADBW)
        self.assertEqual((ins.op, ins.width), ("psadbw", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xF6, 0xC1])

    def test_sums_absolute_byte_differences_per_half(self):
        m = run(x86_115, PSADBW, {1: pack([1] * 8 + [10] * 8, 1), 2: pack([2] * 16, 1)})
        # low half: 8 * |2 - 1| = 8; high half: 8 * |2 - 10| = 64
        self.assertEqual(m.xmm[2], 8 | 64 << 64)

    def test_equal_operands_give_zero_everywhere(self):
        m = run(x86_115, PSADBW, {1: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
                                  2: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF})
        self.assertEqual(m.xmm[2], 0)


if __name__ == "__main__":
    unittest.main()
