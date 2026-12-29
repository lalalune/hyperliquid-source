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



class VexifmaTests(unittest.TestCase):
    def test_vpmadd52luq_masks_to_52_bits(self):
        m = run([0xC4, 0xE2, 0xF1, 0xB4, 0xC2],
                xmm0=lanes(8, 5, 7),
                xmm1=lanes(8, (0xFFF << 52) | 3, (0xABC << 52) | 4),
                xmm2=lanes(8, 10, 20))
        self.assertEqual(m.xmm[0], lanes(8, 35, 87))

    def test_vpmadd52huq(self):
        low52 = (1 << 52) - 1
        m = run([0xC4, 0xE2, 0xF1, 0xB5, 0xC2],
                xmm0=0, xmm1=lanes(8, low52, 1 << 51), xmm2=lanes(8, low52, 4))
        self.assertEqual(m.xmm[0], lanes(8, (low52 * low52) >> 52, 2))


if __name__ == "__main__":
    unittest.main()
