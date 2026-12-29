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



class VexblendTests(unittest.TestCase):
    def test_vblendps_pd_vpblendw(self):
        m = run([0xC4, 0xE3, 0x71, 0x0C, 0xC2, 0x05],
                xmm1=lanes(4, 1, 2, 3, 4), xmm2=lanes(4, 10, 20, 30, 40))
        self.assertEqual(m.xmm[0], lanes(4, 10, 2, 30, 4))
        m = run([0xC4, 0xE3, 0x71, 0x0D, 0xC2, 0x02],
                xmm1=lanes(8, 1, 2), xmm2=lanes(8, 10, 20))
        self.assertEqual(m.xmm[0], lanes(8, 1, 20))
        m = run([0xC4, 0xE3, 0x71, 0x0E, 0xC2, 0x81],
                xmm1=lanes(2, 1, 2, 3, 4, 5, 6, 7, 8),
                xmm2=lanes(2, 10, 20, 30, 40, 50, 60, 70, 80))
        self.assertEqual(m.xmm[0], lanes(2, 10, 2, 3, 4, 5, 6, 7, 80))

    def test_vblendvps_vpblendvb_mask_reg(self):
        mask = lanes(4, 0x80000000, 0, 0xFFFFFFFF, 0x7FFFFFFF)
        m = run([0xC4, 0xE3, 0x71, 0x4A, 0xC2, 0x30],
                xmm1=lanes(4, 1, 2, 3, 4), xmm2=lanes(4, 10, 20, 30, 40), xmm3=mask)
        self.assertEqual(m.xmm[0], lanes(4, 10, 2, 30, 4))
        m = run([0xC4, 0xE3, 0x71, 0x4C, 0xC2, 0x30],
                xmm1=lanes(1, *range(16)), xmm2=lanes(1, *range(100, 116)),
                xmm3=lanes(1, 0x80, 0, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 100 | 1 << 8)


if __name__ == "__main__":
    unittest.main()
