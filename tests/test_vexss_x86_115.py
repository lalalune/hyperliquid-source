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


class VexssTests(unittest.TestCase):
    UPPER = 0xA5A5A5A5A5A5A5A5A5A5A5A5 << 32

    def test_vaddss_three_operand_upper_from_src1(self):
        m = run([0xC5, 0xF2, 0x58, 0xC2],  # vaddss xmm0, xmm1, xmm2
                xmm1=self.UPPER | f32(1.5), xmm2=f32(2.25))
        self.assertEqual(m.xmm[0], self.UPPER | f32(3.75))

    def test_vminss_vmaxss_second_operand_on_nan(self):
        snan = 0x7F800001
        m = run([0xC5, 0xF2, 0x5D, 0xC2], xmm1=f32(1.0), xmm2=snan)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, snan)
        m = run([0xC5, 0xF2, 0x5F, 0xC2], xmm1=snan, xmm2=f32(1.0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(1.0))

    def test_vaddss_snan_quieted_and_vdivss_zero(self):
        m = run([0xC5, 0xF2, 0x58, 0xC2], xmm1=0x7F800001, xmm2=f32(1.0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001)
        m = run([0xC5, 0xF2, 0x5E, 0xC2], xmm1=f32(1.0), xmm2=f32(0.0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000)
        m = run([0xC5, 0xF2, 0x5E, 0xC2], xmm1=f32(0.0), xmm2=f32(0.0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFC00000)

    def test_vmovss_register_merge_and_memory_zero(self):
        m = run([0xC5, 0xF2, 0x10, 0xC2], xmm1=self.UPPER | f32(9.0), xmm2=f32(3.0))
        self.assertEqual(m.xmm[0], self.UPPER | f32(3.0))
        machine = x86_115.Machine(None)
        machine.xmm[1] = self.UPPER | f32(9.0)
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 4, f32(3.0))
        machine.step(x86_115.decode(window([0xC5, 0xF2, 0x10, 0x00]), 0))
        self.assertEqual(machine.xmm[0], f32(3.0))


if __name__ == "__main__":
    unittest.main()
