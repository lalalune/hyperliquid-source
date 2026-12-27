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


PHMINPOSUW = [0x66, 0x0F, 0x38, 0x41, 0xD1]


class PhminposuwTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PHMINPOSUW)
        self.assertEqual((ins.op, ins.width), ("phminposuw", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x41, 0xC1])

    def test_returns_value_in_word_zero_and_index_in_word_one(self):
        m = run(x86_115, PHMINPOSUW, {1: pack([9, 4, 0xFFFF, 4, 2, 7, 8, 9], 2)})
        self.assertEqual(m.xmm[2], 2 | 4 << 16)

    def test_first_index_wins_on_a_tie(self):
        m = run(x86_115, PHMINPOSUW, {1: pack([5, 5, 9, 9, 9, 9, 9, 9], 2)})
        self.assertEqual(m.xmm[2], 5)

    def test_last_lane_can_be_the_minimum(self):
        m = run(x86_115, PHMINPOSUW, {1: pack([0xFFFF] * 7 + [1], 2)})
        self.assertEqual(m.xmm[2], 1 | 7 << 16)


if __name__ == "__main__":
    unittest.main()
