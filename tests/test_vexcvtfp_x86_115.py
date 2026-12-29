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



class VexcvtfpTests(unittest.TestCase):
    def test_ps2pd_pd2ps(self):
        m = run([0xC5, 0xF8, 0x5A, 0xC1],
                xmm1=lanes(4, 0x7F800001, f32(1.5), f32(9.0), 0))
        self.assertEqual(m.xmm[0], lanes(8, 0x7FF8000020000000, f64(1.5)))
        m = run([0xC5, 0xF9, 0x5A, 0xC1],
                xmm1=lanes(8, f64(1e300), f64(-2.5)))
        self.assertEqual(m.xmm[0], lanes(4, 0x7F800000, f32(-2.5), 0, 0))

    def test_scalar_upper_bits_from_first_source(self):
        m = run([0xC5, 0xF2, 0x5A, 0xC2],
                xmm1=lanes(8, 0x1111, 0x2222), xmm2=lanes(4, f32(3.5), 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(8, f64(3.5), 0x2222))
        m = run([0xC5, 0xF3, 0x5A, 0xC2],
                xmm1=lanes(4, 0, 0x12345678, 0xCAFEBABE, 0xDEADBEEF),
                xmm2=lanes(8, 0x7FF0000000000001, 0))
        self.assertEqual(m.xmm[0], lanes(4, 0x7FC00000, 0x12345678,
                                         0xCAFEBABE, 0xDEADBEEF))


if __name__ == "__main__":
    unittest.main()
