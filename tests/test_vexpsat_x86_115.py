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



class VexpsatTests(unittest.TestCase):
    def test_vpaddsb_vpaddusb_vpsubsw(self):
        m = run([0xC5, 0xF1, 0xEC, 0xC2], xmm1=lanes(1, 100, 0x80, *([0] * 14)),
                xmm2=lanes(1, 100, 0xFF, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 127 | 0x80 << 8)
        m = run([0xC5, 0xF1, 0xDC, 0xC2], xmm1=lanes(1, 200, *([0] * 15)),
                xmm2=lanes(1, 100, *([0] * 15)))
        self.assertEqual(m.xmm[0] & 0xFF, 255)
        m = run([0xC5, 0xF1, 0xE9, 0xC2], xmm1=lanes(2, 0x8000, *([0] * 7)),
                xmm2=lanes(2, 1, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x8000)

    def test_vpavgb_w_and_minmax(self):
        m = run([0xC5, 0xF1, 0xE0, 0xC2], xmm1=lanes(1, 10, 11, *([0] * 14)),
                xmm2=lanes(1, 11, 11, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 11 | 11 << 8)
        m = run([0xC5, 0xF1, 0xDE, 0xC2], xmm1=lanes(1, 10, *([0] * 15)),
                xmm2=lanes(1, 20, *([0] * 15)))
        self.assertEqual(m.xmm[0] & 0xFF, 20)
        m = run([0xC5, 0xF1, 0xEA, 0xC2], xmm1=lanes(2, 0xFFFF, *([0] * 7)),
                xmm2=lanes(2, 1, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFFFF)


if __name__ == "__main__":
    unittest.main()
