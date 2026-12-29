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


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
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



class VexsqrtTests(unittest.TestCase):
    def test_vsqrtps_lanes(self):
        m = run([0xC5, 0xF8, 0x51, 0xC2],
                xmm2=lanes(4, f32(4.0), f32(2.0), f32(-1.0), 0x80000000))
        self.assertEqual(m.xmm[0],
                         lanes(4, f32(2.0), f32(2.0 ** 0.5), 0xFFC00000, 0x80000000))

    def test_vsqrtpd_snan_and_vsqrtss_upper(self):
        m = run([0xC5, 0xF9, 0x51, 0xC2],
                xmm2=lanes(8, 0x7FF0000000000001, f64(9.0)))
        self.assertEqual(m.xmm[0], lanes(8, 0x7FF8000000000001, f64(3.0)))
        m = run([0xC5, 0xF2, 0x51, 0xC2],
                xmm1=lanes(4, f32(1.0), 0xBBBBBBBB, 0, 0),
                xmm2=lanes(4, f32(16.0), 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(4, f32(4.0), 0xBBBBBBBB, 0, 0))


if __name__ == "__main__":
    unittest.main()
