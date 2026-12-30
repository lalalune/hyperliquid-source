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



class EvexpopcntTests(unittest.TestCase):
    def test_vpopcntd(self):
        m = run([98, 242, 125, 8, 85, 194],
                xmm2=lanes(4, 0b1011, 0xFF, 0, 0x80000000))
        self.assertEqual(m.xmm[0], lanes(4, 3, 8, 0, 1))

    def test_vpopcntb(self):
        m = run([98, 242, 125, 8, 84, 194],
                xmm2=lanes(1, 0xFF, 0x0F, 0, 1, *([0] * 12)))
        self.assertEqual(m.xmm[0], lanes(1, 8, 4, 0, 1, *([0] * 12)))


if __name__ == "__main__":
    unittest.main()
