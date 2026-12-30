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



class EvexpsravTests(unittest.TestCase):
    def test_vpsravd(self):
        m = run([98, 242, 117, 8, 70, 194],
                xmm1=lanes(4, -16, 256, -1, 100), xmm2=lanes(4, 2, 4, 5, 0))
        self.assertEqual(m.xmm[0], lanes(4, -4, 16, -1, 100))

    def test_vpsravw(self):
        m = run([98, 242, 245, 8, 17, 194],
                xmm1=lanes(2, -32, 64, -1, 100, 0, 0, 0, 0),
                xmm2=lanes(2, 2, 3, 4, 1, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(2, -8, 8, -1, 50, 0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
