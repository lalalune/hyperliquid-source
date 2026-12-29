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


class VexsdTests(unittest.TestCase):
    UPPER = 0xA5A5A5A5A5A5A5A5 << 64

    def test_vaddsd_three_operand_upper_from_src1(self):
        m = run([0xC5, 0xF3, 0x58, 0xC2],  # vaddsd xmm0, xmm1, xmm2
                xmm1=self.UPPER | f64(1.5), xmm2=f64(2.25))
        self.assertEqual(m.xmm[0], self.UPPER | f64(3.75))

    def test_vminsd_vmaxsd_second_operand_on_nan(self):
        snan = 0x7FF0000000000001
        m = run([0xC5, 0xF3, 0x5D, 0xC2], xmm1=f64(1.0), xmm2=snan)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, snan)
        m = run([0xC5, 0xF3, 0x5F, 0xC2], xmm1=snan, xmm2=f64(1.0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, f64(1.0))

    def test_vsubsd_indefinite_and_vmovsd_merge(self):
        inf = 0x7FF0000000000000
        m = run([0xC5, 0xF3, 0x5C, 0xC2], xmm1=inf, xmm2=inf)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 0xFFF8000000000000)
        m = run([0xC5, 0xF3, 0x10, 0xC2], xmm1=self.UPPER | f64(9.0), xmm2=f64(3.0))
        self.assertEqual(m.xmm[0], self.UPPER | f64(3.0))


if __name__ == "__main__":
    unittest.main()
