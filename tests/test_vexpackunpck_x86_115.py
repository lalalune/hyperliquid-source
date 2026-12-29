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



class VexpackunpckTests(unittest.TestCase):
    def test_vpacksswb_usdw(self):
        m = run([0xC5, 0xF1, 0x63, 0xC2],
                xmm1=lanes(2, 200, 0xFF38, *([0] * 6)),
                xmm2=lanes(2, 5, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFFFF, 127 | 0x80 << 8 | 0 << 16)
        self.assertEqual(m.xmm[0] >> 64 & 0xFF, 5)
        m = run([0xC4, 0xE2, 0x71, 0x2B, 0xC2],
                xmm1=lanes(4, 70000, 0xFFFFFFFF, 0, 0),
                xmm2=lanes(4, 9, 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(2, 0xFFFF, 0, 0, 0, 9, 0, 0, 0))

    def test_vpunpcklbw_hqdq(self):
        m = run([0xC5, 0xF1, 0x60, 0xC2], xmm1=lanes(1, *range(16)),
                xmm2=lanes(1, *range(100, 116)))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0 | 100 << 8 | 1 << 16 | 101 << 24)
        m = run([0xC5, 0xF1, 0x6D, 0xC2], xmm1=lanes(8, 1, 2), xmm2=lanes(8, 10, 20))
        self.assertEqual(m.xmm[0], lanes(8, 2, 20))


if __name__ == "__main__":
    unittest.main()
