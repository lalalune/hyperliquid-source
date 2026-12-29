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



class VexcvtintTests(unittest.TestCase):
    def test_dq2ps_ps2dq(self):
        m = run([0xC5, 0xF8, 0x5B, 0xC1],
                xmm1=lanes(4, -3 & 0xFFFFFFFF, 16777217, 0, 100))
        self.assertEqual(m.xmm[0], lanes(4, f32(-3.0), f32(16777216.0), 0, f32(100.0)))
        m = run([0xC5, 0xF9, 0x5B, 0xC1],
                xmm1=lanes(4, f32(2.5), f32(3.5), f32(float("nan")), f32(-1.9)))
        self.assertEqual(m.xmm[0], lanes(4, 2, 4, 0x80000000, -2 & 0xFFFFFFFF))
        m = run([0xC5, 0xFA, 0x5B, 0xC1],
                xmm1=lanes(4, f32(2.9), f32(-1.9), f32(2147483648.0), 0))
        self.assertEqual(m.xmm[0], lanes(4, 2, -1 & 0xFFFFFFFF, 0x80000000, 0))

    def test_dq2pd_pd2dq(self):
        m = run([0xC5, 0xFA, 0xE6, 0xC1], xmm1=lanes(4, -7 & 0xFFFFFFFF, 123456789, 0, 0))
        self.assertEqual(m.xmm[0], lanes(8, f64(-7.0), f64(123456789.0)))
        m = run([0xC5, 0xF9, 0xE6, 0xC1], xmm1=lanes(8, f64(-1.9), f64(2.9)))
        self.assertEqual(m.xmm[0], lanes(4, -1 & 0xFFFFFFFF, 2, 0, 0))
        m = run([0xC5, 0xFB, 0xE6, 0xC1], xmm1=lanes(8, f64(2.5), f64(float("inf"))))
        self.assertEqual(m.xmm[0], lanes(4, 2, 0x80000000, 0, 0))


if __name__ == "__main__":
    unittest.main()
