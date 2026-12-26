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


class Sse41MinMaxTests(unittest.TestCase):
    def test_decode_all_eight(self):
        names = {0x38: "pminsb", 0x39: "pminsd", 0x3A: "pminuw", 0x3B: "pminud",
                 0x3C: "pmaxsb", 0x3D: "pmaxsd", 0x3E: "pmaxuw", 0x3F: "pmaxud"}
        for three, name in names.items():
            with self.subTest(name=name):
                ins = dec(x86_115, [0x66, 0x0F, 0x38, three, 0xC1])
                self.assertEqual(ins.op, name)
                self.assertEqual(ins.width, 16)
        # no 66 prefix: not this table
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x38, 0xC1])

    def test_signed_byte_treats_high_bit_as_negative(self):
        # 0xFF is -1, smaller than 1: pminsb keeps 0xFF, pmaxsb keeps 1
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x38, 0xC1],
                {0: pack([0xFF], 1), 1: pack([1], 1)})
        self.assertEqual(m.xmm[0], pack([0xFF], 1))
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x3C, 0xC1],
                {0: pack([0xFF], 1), 1: pack([1], 1)})
        self.assertEqual(m.xmm[0], pack([1], 1))

    def test_unsigned_word_treats_high_bit_as_large(self):
        # 0xFFFF as unsigned is larger than 1: pminuw keeps 1, pmaxuw keeps 0xFFFF
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x3A, 0xC1],
                {0: pack([0xFFFF], 2), 1: pack([1], 2)})
        self.assertEqual(m.xmm[0], pack([1], 2))
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x3E, 0xC1],
                {0: pack([0xFFFF], 2), 1: pack([1], 2)})
        self.assertEqual(m.xmm[0], pack([0xFFFF], 2))

    def test_signed_dword_and_unsigned_dword(self):
        # pmaxsd: -5 (0xFFFFFFFB) vs 3 -> 3; pmaxud: 0xFFFFFFFB as unsigned
        # is the largest dword -> keeps 0xFFFFFFFB
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x3D, 0xC1],
                {0: pack([0xFFFFFFFB], 4), 1: pack([3], 4)})
        self.assertEqual(m.xmm[0], pack([3], 4))
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x3F, 0xC1],
                {0: pack([0xFFFFFFFB], 4), 1: pack([3], 4)})
        self.assertEqual(m.xmm[0], pack([0xFFFFFFFB], 4))

    def test_all_lanes_written(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x39, 0xC1],
                {0: pack([1, 9, 0xFFFFFFFF, 4], 4), 1: pack([5, 2, 7, 0xFFFFFFFF], 4)})
        self.assertEqual(m.xmm[0], pack([1, 2, 0xFFFFFFFF, 0xFFFFFFFF], 4))


if __name__ == "__main__":
    unittest.main()
