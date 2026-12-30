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



class Evexfp16arithTests(unittest.TestCase):
    def test_vaddph(self):
        m = run([98, 245, 116, 8, 88, 194],
                xmm1=halves(1, 2, 3, 4, 0, 0, 0, 0),
                xmm2=halves(10, 20, 30, 40, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0], halves(11, 22, 33, 44, 0, 0, 0, 0))

    def test_vaddsh_scalar_upper_from_src1(self):
        m = run([98, 245, 118, 8, 88, 194],
                xmm1=lanes(2, f16(5), 0x1111, 0x2222, 0x3333, 0, 0, 0, 0),
                xmm2=halves(2, 0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0],
                         lanes(2, f16(7), 0x1111, 0x2222, 0x3333, 0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
