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


PBLENDVB = [0x66, 0x0F, 0x38, 0x10, 0xD1]


class PblendvbTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PBLENDVB)
        self.assertEqual((ins.op, ins.width), ("pblendvb", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x10, 0xC1])

    def test_mask_high_bit_selects_the_byte(self):
        mask = int.from_bytes(bytes([0x80, 0x7F, 0xFF, 0x00]), "little")
        src = int.from_bytes(bytes([0xAA, 0xBB, 0xCC, 0xDD]), "little")
        dest = int.from_bytes(bytes([1, 2, 3, 4]), "little")
        m = run(x86_115, PBLENDVB, {0: mask, 1: src, 2: dest})
        out = m.xmm[2].to_bytes(16, "little")
        self.assertEqual(out[:4], bytes([0xAA, 2, 0xCC, 4]))


if __name__ == "__main__":
    unittest.main()
