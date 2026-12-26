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


class PavgTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0xE0, 0xC1]).op, "pavgb")
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0xE3, 0xC1]).op, "pavgw")
        # the register form still needs the 66 prefix: 0F E0 alone is MMX-only
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xE0, 0xC1])

    def test_pavgb_rounds_up(self):
        # (250 + 10 + 1) >> 1 = 130; (3 + 4 + 1) >> 1 = 4
        m = run(x86_115, [0x66, 0x0F, 0xE0, 0xC1],
                {0: pack([250, 3, 0], 1), 1: pack([10, 4, 0], 1)})
        self.assertEqual(m.xmm[0], pack([130, 4, 0], 1))
        # saturation of the average: 255 and 255 stay 255, never wrap to 0
        m = run(x86_115, [0x66, 0x0F, 0xE0, 0xC1],
                {0: pack([255], 1), 1: pack([255], 1)})
        self.assertEqual(m.xmm[0], pack([255], 1))

    def test_pavgw_rounds_up(self):
        # (0xFFFF + 1 + 1) >> 1 = 0x8000 with the unsigned 16-bit lanes
        m = run(x86_115, [0x66, 0x0F, 0xE3, 0xC1],
                {0: pack([0xFFFF, 7], 2), 1: pack([1, 8], 2)})
        self.assertEqual(m.xmm[0], pack([0x8000, 8], 2))


if __name__ == "__main__":
    unittest.main()
