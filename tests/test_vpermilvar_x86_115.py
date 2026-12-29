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


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None, kregs=None, mxcsr=None):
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
    if kregs is not None:
        machine.kregs = list(kregs)
    if mxcsr is not None:
        machine.mxcsr = mxcsr
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class VpermilvarTests(unittest.TestCase):
    def test_permilps_variable(self):
        m = run([0xC4, 0xE2, 0x71, 0x0C, 0xC2],
                xmm1=lanes(4, 10, 11, 12, 13), xmm2=lanes(4, 3, 2, 1, 0))
        self.assertEqual(m.xmm[0], lanes(4, 13, 12, 11, 10))

    def test_permilpd_control_bit1(self):
        m = run([0xC4, 0xE2, 0x71, 0x0D, 0xC2],
                xmm1=lanes(8, f64(1.0), f64(2.0)), xmm2=lanes(8, 2, 0))
        self.assertEqual(m.xmm[0], lanes(8, f64(2.0), f64(1.0)))


if __name__ == "__main__":
    unittest.main()
