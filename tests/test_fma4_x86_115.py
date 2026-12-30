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



class Fma4Tests(unittest.TestCase):
    def test_vfmaddps_four_operands(self):
        m = run([196, 227, 241, 104, 195, 32],
                xmm1=singles(2, 3, 4, 5), xmm2=singles(10, 10, 10, 10),
                xmm3=singles(1, 1, 1, 1))
        self.assertEqual(m.xmm[0], singles(21, 31, 41, 51))

    def test_vfmaddss_scalar_upper_from_src1(self):
        m = run([196, 227, 241, 106, 195, 32],
                xmm1=singles(2, 9, 9, 9), xmm2=singles(3, 0, 0, 0),
                xmm3=singles(1, 0, 0, 0))
        self.assertEqual(m.xmm[0], singles(7, 9, 9, 9))


if __name__ == "__main__":
    unittest.main()
