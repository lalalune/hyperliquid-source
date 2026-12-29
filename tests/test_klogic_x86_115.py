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



class KlogicTests(unittest.TestCase):
    def test_kandw_and_kaddw_wrap(self):
        m = run([0xC5, 0xEC, 0x41, 0xCB],
                kregs=[0, 0, 0xFF00, 0x0FF0, 0, 0, 0, 0])
        self.assertEqual(m.kregs[1], 0x0F00)
        m = run([0xC5, 0xEC, 0x4A, 0xCB],
                kregs=[0, 0, 0xFFFF, 2, 0, 0, 0, 0])
        self.assertEqual(m.kregs[1], 1)

    def test_knotb(self):
        m = run([0xC5, 0xF9, 0x44, 0xCA],
                kregs=[0, 0, 0x0F, 0, 0, 0, 0, 0])
        self.assertEqual(m.kregs[1], 0xF0)


if __name__ == "__main__":
    unittest.main()
