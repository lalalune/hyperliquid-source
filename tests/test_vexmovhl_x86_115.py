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



class VexmovhlTests(unittest.TestCase):
    def test_movhlps_movlhps(self):
        m = run([0xC5, 0xF0, 0x12, 0xC2],
                xmm1=lanes(8, 0x1111, 0x2222), xmm2=lanes(8, 0x3333, 0x4444))
        self.assertEqual(m.xmm[0], lanes(8, 0x4444, 0x2222))
        m = run([0xC5, 0xF0, 0x16, 0xC2],
                xmm1=lanes(8, 0x1111, 0x2222), xmm2=lanes(8, 0x3333, 0x4444))
        self.assertEqual(m.xmm[0], lanes(8, 0x1111, 0x3333))

    def test_load_store_halves(self):
        m = run([0xC5, 0xF0, 0x12, 0x00], xmm1=lanes(8, 0x1111, 0x2222),
                mem=lanes(8, 0xAAAA, 0xBBBB))
        self.assertEqual(m.xmm[0], lanes(8, 0xAAAA, 0x2222))
        m = run([0xC5, 0xF1, 0x16, 0x00], xmm1=lanes(8, 0x1111, 0x2222),
                mem=lanes(8, 0xAAAA, 0xBBBB))
        self.assertEqual(m.xmm[0], lanes(8, 0x1111, 0xAAAA))
        m = run([0xC5, 0xF8, 0x17, 0x00], xmm0=lanes(8, 0x1111, 0x2222), mem=0)
        self.assertEqual(m.memory.read(HEAP, 8), 0x2222)


if __name__ == "__main__":
    unittest.main()
