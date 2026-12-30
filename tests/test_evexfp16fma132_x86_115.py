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


def f16(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


def halves(*values):
    return lanes(2, *[f16(v) for v in values])



class Evexfp16fma132Tests(unittest.TestCase):
    def test_vfmadd132ph(self):
        m = run([98, 246, 117, 8, 152, 194],
                xmm0=halves(2, 3, 0, 0, 0, 0, 0, 0),
                xmm1=halves(10, 20, 0, 0, 0, 0, 0, 0),
                xmm2=halves(4, 5, 0, 0, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0], halves(18, 35, 0, 0, 0, 0, 0, 0))

    def test_vfmadd132sh_scalar(self):
        m = run([98, 246, 117, 8, 153, 194],
                xmm0=lanes(2, f16(2), 0x1111, 0, 0, 0, 0, 0, 0),
                xmm1=halves(10, 0, 0, 0, 0, 0, 0, 0),
                xmm2=halves(4, 0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0],
                         lanes(2, f16(18), 0x1111, 0, 0, 0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
