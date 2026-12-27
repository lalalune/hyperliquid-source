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


PBLENDW = [0x66, 0x0F, 0x3A, 0x0E, 0xD1, 0xAA]   # pblendw xmm2, xmm1, 0xAA


class PblendwTests(unittest.TestCase):
    def test_decode_carries_the_mask(self):
        ins = dec(x86_115, PBLENDW)
        self.assertEqual((ins.op, ins.width, ins.target), ("pblendw", 16, 0xAA))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x3A, 0x0E, 0xC1, 0xAA])

    def test_mask_bit_picks_the_source_word(self):
        src = pack([0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888], 2)
        dest = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        m = run(x86_115, PBLENDW, {1: src, 2: dest})
        self.assertEqual(m.xmm[2], pack([1, 0x2222, 3, 0x4444, 5, 0x6666, 7, 0x8888], 2))

    def test_zero_mask_keeps_the_destination(self):
        raw = [0x66, 0x0F, 0x3A, 0x0E, 0xD1, 0x00]
        dest = pack([9, 8, 7, 6, 5, 4, 3, 2], 2)
        m = run(x86_115, raw, {1: 0, 2: dest})
        self.assertEqual(m.xmm[2], dest)


if __name__ == "__main__":
    unittest.main()
