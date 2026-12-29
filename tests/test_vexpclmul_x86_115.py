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



class VexpclmulTests(unittest.TestCase):
    def test_low_low_and_high_high(self):
        m = run([0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x00],
                xmm1=0b1011, xmm2=0b1101)
        # carry-less 1011 * 1101 = 1111111
        self.assertEqual(m.xmm[0], 0b1111111)
        m = run([0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x11],
                xmm1=3 << 64, xmm2=5 << 64)
        self.assertEqual(m.xmm[0], 15)

    def test_cross_qwords(self):
        m = run([0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x10],
                xmm1=0xFF, xmm2=0xFF << 64)
        self.assertEqual(m.xmm[0], 0x5555)
        m = run([0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x01],
                xmm1=0xFF << 64, xmm2=1)
        self.assertEqual(m.xmm[0], 0xFF)


if __name__ == "__main__":
    unittest.main()
