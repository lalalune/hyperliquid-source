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
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return self.read(addr, count)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.unsupported_flags = set()
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class PsadbwTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0xF6, 0xC1]).op, "psadbw")
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xF6, 0xC1])

    def test_sums_absolute_differences_per_qword(self):
        # low 64 bits: |10-20| + |250-0| = 10 + 250 = 260 (fits, no wrap)
        # high 64 bits: |5-1| = 4; the rest of each qword is zero
        left = pack([10, 250] + [0] * 6 + [5] + [0] * 7, 1)
        right = pack([20, 0] + [0] * 6 + [1] + [0] * 7, 1)
        m = run(x86_115, [0x66, 0x0F, 0xF6, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], 260 | (4 << 64))

    def test_matches_reference_loop(self):
        # 255 vs 0 over all eight bytes of the low qword: 8 * 255 = 2040
        left = pack([255] * 8 + [0] * 8, 1)
        right = 0
        m = run(x86_115, [0x66, 0x0F, 0xF6, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], 2040)


if __name__ == "__main__":
    unittest.main()
