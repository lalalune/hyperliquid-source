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



class VexaddsubhTests(unittest.TestCase):
    def test_addsubps_pd(self):
        m = run([0xC5, 0xF3, 0xD0, 0xC2],
                xmm1=lanes(4, f32(10.0), f32(10.0), f32(10.0), f32(10.0)),
                xmm2=lanes(4, f32(1.0), f32(2.0), f32(3.0), f32(4.0)))
        self.assertEqual(m.xmm[0], lanes(4, f32(9.0), f32(12.0), f32(7.0), f32(14.0)))
        m = run([0xC5, 0xF1, 0xD0, 0xC2],
                xmm1=lanes(8, f64(10.0), f64(10.0)), xmm2=lanes(8, f64(1.0), f64(2.0)))
        self.assertEqual(m.xmm[0], lanes(8, f64(9.0), f64(12.0)))

    def test_hadd_hsub(self):
        m = run([0xC5, 0xF3, 0x7C, 0xC2],
                xmm1=lanes(4, f32(1.0), f32(2.0), f32(3.0), f32(4.0)),
                xmm2=lanes(4, f32(10.0), f32(20.0), f32(30.0), f32(40.0)))
        self.assertEqual(m.xmm[0], lanes(4, f32(3.0), f32(7.0), f32(30.0), f32(70.0)))
        m = run([0xC5, 0xF1, 0x7D, 0xC2],
                xmm1=lanes(8, f64(5.0), f64(2.0)), xmm2=lanes(8, f64(9.0), f64(4.0)))
        self.assertEqual(m.xmm[0], lanes(8, f64(3.0), f64(5.0)))


if __name__ == "__main__":
    unittest.main()
