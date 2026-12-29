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


class Vexf16cTests(unittest.TestCase):
    def test_vcvtph2ps(self):
        # halves 1.0, 2.0, -0.0, inf -> singles
        m = run([0xC4, 0xE2, 0x79, 0x13, 0xC1],  # vcvtph2ps xmm0, xmm1
                xmm1=lanes(2, 0x3C00, 0x4000, 0x8000, 0x7C00))
        self.assertEqual(m.xmm[0], lanes(4, f32(1.0), f32(2.0), 0x80000000, 0x7F800000))
        # subnormal half 2^-24 and SNaN half quieted
        m = run([0xC4, 0xE2, 0x79, 0x13, 0xC1], xmm1=lanes(2, 0x0001, 0x7C01, 0, 0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(2.0 ** -24))
        self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0x7FC02000)

    def test_vcvtps2ph_rounding(self):
        src = lanes(4, f32(1.0), f32(65504.0), f32(65520.0), f32(2.0 ** -25))
        m = run([0xC4, 0xE3, 0x79, 0x1D, 0xC1, 0x00],  # vcvtps2ph xmm1, xmm0, 0
                xmm0=src, xmm1=(1 << 128) - 1)
        self.assertEqual(m.xmm[1], lanes(2, 0x3C00, 0x7BFF, 0x7C00, 0x0000))
        m = run([0xC4, 0xE3, 0x79, 0x1D, 0xC1, 0x03], xmm0=src)  # truncate
        self.assertEqual(m.xmm[1] >> 32 & 0xFFFF, 0x7BFF)

    def test_vcvtps2ph_mxcsr_mode_refused(self):
        with self.assertRaises(x86_115.Halt):
            run([0xC4, 0xE3, 0x79, 0x1D, 0xC1, 0x04], xmm0=0)


if __name__ == "__main__":
    unittest.main()
