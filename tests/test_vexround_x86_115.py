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



class VexroundTests(unittest.TestCase):
    def test_vroundps_modes(self):
        src = lanes(4, f32(2.5), f32(-2.5), f32(1.5), f32(0.5))
        m = run([0xC4, 0xE3, 0x79, 0x08, 0xC2, 0x00], xmm2=src)
        self.assertEqual(m.xmm[0], lanes(4, f32(2.0), f32(-2.0), f32(2.0), f32(0.0)))
        m = run([0xC4, 0xE3, 0x79, 0x08, 0xC2, 0x01], xmm2=src)
        self.assertEqual(m.xmm[0], lanes(4, f32(2.0), f32(-3.0), f32(1.0), f32(0.0)))
        m = run([0xC4, 0xE3, 0x79, 0x08, 0xC2, 0x02], xmm2=src)
        self.assertEqual(m.xmm[0], lanes(4, f32(3.0), f32(-2.0), f32(2.0), f32(1.0)))

    def test_vroundsd_upper_and_mxcsr_refused(self):
        m = run([0xC4, 0xE3, 0x71, 0x0B, 0xC2, 0x03],
                xmm1=lanes(8, f64(1.0), 0xCCCCCCCCCCCCCCCC),
                xmm2=lanes(8, f64(-2.75), 0))
        self.assertEqual(m.xmm[0], lanes(8, f64(-2.0), 0xCCCCCCCCCCCCCCCC))
        machine = x86_115.Machine(None)
        with self.assertRaises(x86_115.Halt):
            machine.step(x86_115.decode(
                window([0xC4, 0xE3, 0x79, 0x08, 0xC2, 0x04]), 0))


if __name__ == "__main__":
    unittest.main()
