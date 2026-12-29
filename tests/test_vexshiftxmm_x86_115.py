import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

HEAP = 0x600000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 16, mem)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class VexshiftxmmTests(unittest.TestCase):
    def test_logical_shifts_by_count(self):
        m = run([0xC5, 0xF1, 0xD1, 0xC2],
                xmm1=lanes(2, 0x8000, 0x00FF, 0, 0, 0, 0, 0, 0), xmm2=4)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, lanes(2, 0x0800, 0x000F))
        m = run([0xC5, 0xF1, 0xF3, 0xC2],
                xmm1=lanes(8, 1, 2), xmm2=63)
        self.assertEqual(m.xmm[0], lanes(8, 1 << 63, 0))

    def test_arithmetic_and_overshift(self):
        m = run([0xC5, 0xF1, 0xE2, 0xC2],
                xmm1=lanes(4, 0x80000000, 0x40000000, 0, 0), xmm2=31)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF,
                         lanes(4, 0xFFFFFFFF, 0))
        m = run([0xC5, 0xF1, 0xE1, 0xC2],
                xmm1=lanes(2, 0x8000, 0x7FFF, 0, 0, 0, 0, 0, 0), xmm2=100)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, lanes(2, 0xFFFF, 0))
        m = run([0xC5, 0xF1, 0xD2, 0xC2],
                xmm1=lanes(4, 0xFFFFFFFF, 1, 0, 0), xmm2=32)
        self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
