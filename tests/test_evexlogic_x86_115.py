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



class EvexlogicTests(unittest.TestCase):
    def test_vpandd_and_vpxord(self):
        m = run([0x62, 0xF1, 0x75, 0x08, 0xDB, 0xC2],
                xmm1=0xFF00FF00, xmm2=0x0FF00FF0)
        self.assertEqual(m.xmm[0], 0x0F000F00)
        m = run([0x62, 0xF1, 0x75, 0x08, 0xEF, 0xC2],
                xmm1=0xFF00FF00, xmm2=0x0FF00FF0)
        self.assertEqual(m.xmm[0], 0xF0F0F0F0)

    def test_vpandnd(self):
        m = run([0x62, 0xF1, 0x75, 0x08, 0xDF, 0xC2],
                xmm1=(1 << 128) - 1, xmm2=0x1234)
        self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
