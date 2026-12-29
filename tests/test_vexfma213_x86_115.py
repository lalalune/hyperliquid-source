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



class Vexfma213Tests(unittest.TestCase):
    def test_packed_ps(self):
        # 213: dest = src1 * dest + src3
        m = run([0xC4, 0xE2, 0x71, 0xA8, 0xC2],
                xmm0=lanes(4, *([f32(3.0)] * 4)), xmm1=lanes(4, *([f32(2.0)] * 4)),
                xmm2=lanes(4, *([f32(1.0)] * 4)))
        self.assertEqual(m.xmm[0], lanes(4, *([f32(7.0)] * 4)))

    def test_fnmadd_pd_and_msub_ss(self):
        m = run([0xC4, 0xE2, 0xF1, 0xAC, 0xC2],
                xmm0=lanes(8, f64(3.0), f64(3.0)), xmm1=lanes(8, f64(2.0), f64(2.0)),
                xmm2=lanes(8, f64(1.0), f64(1.0)))
        self.assertEqual(m.xmm[0], lanes(8, f64(-7.0), f64(-7.0)))
        m = run([0xC4, 0xE2, 0x71, 0xAB, 0xC2],
                xmm0=lanes(4, f32(3.0), f32(7.0), f32(8.0), f32(9.0)),
                xmm1=f32(2.0), xmm2=f32(1.0))
        self.assertEqual(m.xmm[0], lanes(4, f32(5.0), f32(7.0), f32(8.0), f32(9.0)))


if __name__ == "__main__":
    unittest.main()
