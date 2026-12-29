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


class VexpdTests(unittest.TestCase):
    def test_vaddpd_lanes(self):
        m = run([0xC5, 0xF1, 0x58, 0xC2],  # vaddpd xmm0, xmm1, xmm2
                xmm1=lanes(8, f64(1.5), f64(-2.0)),
                xmm2=lanes(8, f64(2.25), f64(2.0)))
        self.assertEqual(m.xmm[0], lanes(8, f64(3.75), f64(0.0)))

    def test_vminpd_vmaxpd_nan_lane(self):
        snan = 0x7FF0000000000001
        m = run([0xC5, 0xF1, 0x5D, 0xC2],
                xmm1=lanes(8, f64(1.0), f64(5.0)), xmm2=lanes(8, snan, f64(2.0)))
        self.assertEqual(m.xmm[0], lanes(8, snan, f64(2.0)))
        m = run([0xC5, 0xF1, 0x5F, 0xC2],
                xmm1=lanes(8, snan, f64(5.0)), xmm2=lanes(8, f64(1.0), f64(2.0)))
        self.assertEqual(m.xmm[0], lanes(8, f64(1.0), f64(5.0)))

    def test_vdivpd_zero(self):
        m = run([0xC5, 0xF1, 0x5E, 0xC2],
                xmm1=lanes(8, f64(1.0), f64(0.0)), xmm2=lanes(8, f64(0.0), f64(0.0)))
        self.assertEqual(m.xmm[0], lanes(8, 0x7FF0000000000000, 0xFFF8000000000000))


if __name__ == "__main__":
    unittest.main()
