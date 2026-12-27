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


PALIGNR = [0x66, 0x0F, 0x38, 0x0F, 0xD1, 0x04]   # palignr xmm2, xmm1, 4


class PalignrTests(unittest.TestCase):
    def test_decode_carries_the_byte_count(self):
        ins = dec(x86_115, PALIGNR)
        self.assertEqual((ins.op, ins.width, ins.target), ("palignr", 16, 4))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x0F, 0xC1, 0x04])

    def test_shifts_source_and_destination_bytes_into_one_block(self):
        dest = bytes(range(0x10, 0x20))
        src = bytes(range(0x00, 0x10))
        m = run(x86_115, PALIGNR, {1: int.from_bytes(src, "little"), 2: int.from_bytes(dest, "little")})
        # 4-byte shift right of dest:src = src[4:16] followed by dest[0:4]
        self.assertEqual(m.xmm[2].to_bytes(16, "little"), src[4:] + dest[:4])

    def test_zero_count_returns_the_source(self):
        raw = [0x66, 0x0F, 0x38, 0x0F, 0xD1, 0x00]
        src = bytes(range(0x20, 0x30))
        m = run(x86_115, raw, {1: int.from_bytes(src, "little"), 2: 0xFF})
        self.assertEqual(m.xmm[2].to_bytes(16, "little"), src)

    def test_count_of_16_returns_the_destination(self):
        raw = [0x66, 0x0F, 0x38, 0x0F, 0xD1, 0x10]
        dest = bytes(range(0x40, 0x50))
        m = run(x86_115, raw, {1: 0xFF, 2: int.from_bytes(dest, "little")})
        self.assertEqual(m.xmm[2].to_bytes(16, "little"), dest)


if __name__ == "__main__":
    unittest.main()
