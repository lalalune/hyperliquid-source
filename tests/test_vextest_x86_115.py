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



class VextestTests(unittest.TestCase):
    def test_ptest(self):
        m = run([0xC4, 0xE2, 0x79, 0x17, 0xC1], xmm0=0x0F0F, xmm1=0xF0F0)
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)  # ~src1 has bits of src2
        m = run([0xC4, 0xE2, 0x79, 0x17, 0xC1],
                xmm0=(1 << 128) - 1, xmm1=0x1234)
        self.assertFalse(m.zf)
        self.assertTrue(m.cf)

    def test_testps_testpd_signs(self):
        m = run([0xC4, 0xE2, 0x79, 0x0E, 0xC1],
                xmm0=lanes(4, 0x80000000, 0, 0, 0),
                xmm1=lanes(4, 0, 0x80000000, 0, 0))
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)
        m = run([0xC4, 0xE2, 0x79, 0x0F, 0xC1],
                xmm0=lanes(8, 0x8000000000000000, 0x8000000000000000),
                xmm1=lanes(8, 0x8000000000000000, 0))
        self.assertFalse(m.zf)
        self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
