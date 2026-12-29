import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class VexmovmskTests(unittest.TestCase):
    def test_vmovmskps_pd_pmovmskb(self):
        m = run([0xC5, 0xF8, 0x50, 0xC2],
                xmm2=lanes(4, 0x80000000, 0, 0xFFFFFFFF, 0))
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0b0101)
        m = run([0xC5, 0xF9, 0x50, 0xC2],
                xmm2=lanes(8, 0, 0x8000000000000000))
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0b10)
        m = run([0xC5, 0xF9, 0xD7, 0xC2],
                xmm2=lanes(1, 0x80, 0, 0xFF, *([0] * 13)))
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0b101)

    def test_vmovd_q_pinsrw_pextrw(self):
        m = run([0xC5, 0xF9, 0x6E, 0xC0], regs={0: 0xFFFFFFFF})
        self.assertEqual(m.xmm[0], 0xFFFFFFFF)
        m = run([0xC4, 0xE1, 0xF9, 0x6E, 0xC0], regs={0: (1 << 64) - 1})
        self.assertEqual(m.xmm[0], (1 << 64) - 1)
        m = run([0xC4, 0xE1, 0xF9, 0x7E, 0xD0], xmm2=lanes(8, 42, 99))
        self.assertEqual(m.regs[0], 42)
        m = run([0xC5, 0xF1, 0xC4, 0xC0, 0x04], xmm1=0, regs={0: 0xBEEF})
        self.assertEqual(m.xmm[0], 0xBEEF << 64)
        m = run([0xC5, 0xF9, 0xC5, 0xC2, 0x04],
                xmm2=lanes(2, 0, 0, 0, 0, 0x1234, 0, 0, 0))
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0x1234)


if __name__ == "__main__":
    unittest.main()
