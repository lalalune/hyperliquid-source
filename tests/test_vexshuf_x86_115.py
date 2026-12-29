import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


HEAP = 0x600000000


class VexshufTests(unittest.TestCase):
    def test_vshufps_vshufpd(self):
        m = run([0xC5, 0xF0, 0xC6, 0xC2, 0x1B],  # vshufps xmm0, xmm1, xmm2, 0x1b
                xmm1=lanes(4, 10, 11, 12, 13), xmm2=lanes(4, 20, 21, 22, 23))
        self.assertEqual(m.xmm[0], lanes(4, 13, 12, 21, 20))
        m = run([0xC5, 0xF1, 0xC6, 0xC2, 0x02],  # vshufpd xmm0, xmm1, xmm2, 2
                xmm1=lanes(8, 10, 11), xmm2=lanes(8, 20, 21))
        self.assertEqual(m.xmm[0], lanes(8, 10, 21))

    def test_vpermilps_vpermilpd(self):
        m = run([0xC4, 0xE3, 0x79, 0x04, 0xC1, 0x1B],  # vpermilps xmm0, xmm1, 0x1b
                xmm1=lanes(4, 10, 11, 12, 13))
        self.assertEqual(m.xmm[0], lanes(4, 13, 12, 11, 10))
        m = run([0xC4, 0xE3, 0x79, 0x05, 0xC1, 0x01],  # vpermilpd xmm0, xmm1, 1
                xmm1=lanes(8, 10, 11))
        self.assertEqual(m.xmm[0], lanes(8, 11, 10))

    def test_vbroadcastss(self):
        machine = x86_115.Machine(None)
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 4, f32(2.5))
        machine.step(x86_115.decode(window([0xC4, 0xE2, 0x79, 0x18, 0x00]), 0))
        self.assertEqual(machine.xmm[0], lanes(4, f32(2.5), f32(2.5), f32(2.5), f32(2.5)))


if __name__ == "__main__":
    unittest.main()
