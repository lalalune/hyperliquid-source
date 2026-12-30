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



class Evexpermi2Tests(unittest.TestCase):
    def test_vpermi2b_index_in_vvvv_low_data_in_dest(self):
        m = run([98, 242, 117, 8, 117, 194], xmm0=lanes(1, *range(16)),
                xmm1=lanes(1, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23),
                xmm2=lanes(1, *range(100, 116)))
        self.assertEqual(m.xmm[0], lanes(1, 0, 100, 1, 101, 2, 102, 3, 103,
                                         4, 104, 5, 105, 6, 106, 7, 107))

    def test_vpermi2d(self):
        m = run([98, 242, 117, 8, 118, 194], xmm0=lanes(4, 10, 11, 12, 13),
                xmm1=lanes(4, 7, 0, 4, 3), xmm2=lanes(4, 20, 21, 22, 23))
        self.assertEqual(m.xmm[0], lanes(4, 23, 10, 20, 13))


if __name__ == "__main__":
    unittest.main()
