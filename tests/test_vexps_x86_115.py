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


class VexpsTests(unittest.TestCase):
    def test_vaddps_lanes(self):
        m = run([0xC5, 0xF0, 0x58, 0xC2],  # vaddps xmm0, xmm1, xmm2
                xmm1=lanes(4, f32(1.0), f32(2.0), f32(-3.0), f32(0.5)),
                xmm2=lanes(4, f32(10.0), f32(20.0), f32(3.0), f32(0.25)))
        self.assertEqual(m.xmm[0], lanes(4, f32(11.0), f32(22.0), f32(0.0), f32(0.75)))

    def test_vminps_nan_lane_and_vdivps(self):
        m = run([0xC5, 0xF0, 0x5D, 0xC2],
                xmm1=lanes(4, f32(1.0), f32(5.0), f32(1.0), f32(1.0)),
                xmm2=lanes(4, 0x7F800001, f32(2.0), f32(0.0), f32(-0.0)))
        self.assertEqual(m.xmm[0], lanes(4, 0x7F800001, f32(2.0), f32(0.0), f32(-0.0)))
        m = run([0xC5, 0xF0, 0x5E, 0xC2],
                xmm1=lanes(4, f32(1.0), f32(0.0), f32(-1.0), f32(6.0)),
                xmm2=lanes(4, f32(0.0), f32(0.0), f32(0.0), f32(3.0)))
        self.assertEqual(m.xmm[0], lanes(4, 0x7F800000, 0xFFC00000, 0xFF800000, f32(2.0)))

    def test_ymm_form_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xC5, 0xF4, 0x58, 0xC2]), 0)  # vaddps ymm


if __name__ == "__main__":
    unittest.main()
