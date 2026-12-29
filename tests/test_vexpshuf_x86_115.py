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



class VexpshufTests(unittest.TestCase):
    def test_vpshufb(self):
        m = run([0xC4, 0xE2, 0x71, 0x00, 0xC2],
                xmm1=lanes(1, *range(16)),
                xmm2=lanes(1, 15, 0x80, 0, *([0] * 13)))
        self.assertEqual(m.xmm[0] & 0xFFFFFF, 15 | 0 << 8 | 0 << 16)

    def test_vpshufd_hw_lw_palignr(self):
        m = run([0xC5, 0xF9, 0x70, 0xC2, 0x1B], xmm2=lanes(4, 1, 2, 3, 4))
        self.assertEqual(m.xmm[0], lanes(4, 4, 3, 2, 1))
        m = run([0xC5, 0xFB, 0x70, 0xC2, 0x1B],
                xmm2=lanes(2, 1, 2, 3, 4, 5, 6, 7, 8))
        self.assertEqual(m.xmm[0], lanes(2, 4, 3, 2, 1, 5, 6, 7, 8))
        m = run([0xC4, 0xE3, 0x71, 0x0F, 0xC2, 0x05],
                xmm1=lanes(1, *range(16, 32)), xmm2=lanes(1, *range(16)))
        self.assertEqual(m.xmm[0] & 0xFF, 5)
        self.assertEqual(m.xmm[0] >> 88 & 0xFF, 16)


if __name__ == "__main__":
    unittest.main()
