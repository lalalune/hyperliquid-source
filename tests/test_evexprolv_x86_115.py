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



class EvexprolvTests(unittest.TestCase):
    def test_vprolvd(self):
        m = run([98, 242, 117, 8, 21, 194],
                xmm1=lanes(4, 0x80000001, 0x12345678, 1, 0xFF),
                xmm2=lanes(4, 1, 4, 31, 8))
        self.assertEqual(m.xmm[0], lanes(4, 3, 0x23456781, 0x80000000, 0xFF00))

    def test_vprorvq(self):
        m = run([98, 242, 245, 8, 20, 194],
                xmm1=lanes(8, 0x8000000000000001, 0x10), xmm2=lanes(8, 1, 4))
        self.assertEqual(m.xmm[0], lanes(8, 0xC000000000000000, 1))


if __name__ == "__main__":
    unittest.main()
