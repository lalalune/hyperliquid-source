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



class EvexmultishiftTests(unittest.TestCase):
    def test_vpmultishiftqb(self):
        m = run([98, 242, 245, 8, 131, 194],
                xmm1=lanes(1, 0, 8, 16, 24, 32, 40, 48, 56,
                           0, 8, 16, 24, 32, 40, 48, 56),
                xmm2=lanes(8, 0x0807060504030201, 0x1817161514131211))
        self.assertEqual(m.xmm[0], lanes(1, 1, 2, 3, 4, 5, 6, 7, 8,
                                         0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18))

    def test_vpmultishiftqb_shift_wraps_at_64(self):
        m = run([98, 242, 245, 8, 131, 194],
                xmm1=lanes(1, 64, *([0] * 15)),
                xmm2=lanes(8, 0x0807060504030201, 0))
        self.assertEqual(m.xmm[0] & 0xFF, 1)


if __name__ == "__main__":
    unittest.main()
