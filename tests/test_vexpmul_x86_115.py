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



class VexpmulTests(unittest.TestCase):
    def test_vpmullw_hw_huw_mulld(self):
        m = run([0xC5, 0xF1, 0xD5, 0xC2], xmm1=lanes(2, 0xFFFF, 3, *([0] * 6)),
                xmm2=lanes(2, 2, 4, *([0] * 6)))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFFE | 12 << 16)
        m = run([0xC5, 0xF1, 0xE5, 0xC2], xmm1=lanes(2, 0x4000, *([0] * 7)),
                xmm2=lanes(2, 4, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 1)
        m = run([0xC4, 0xE2, 0x71, 0x40, 0xC2], xmm1=lanes(4, 0xFFFFFFFF, 3, 0, 0),
                xmm2=lanes(4, 2, 4, 0, 0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFE | 12 << 32)

    def test_vpmuludq_maddwd_maddubsw_sadbw(self):
        m = run([0xC5, 0xF1, 0xF4, 0xC2], xmm1=lanes(4, 3, 99, 4, 99),
                xmm2=lanes(4, 5, 99, 6, 99))
        self.assertEqual(m.xmm[0], lanes(8, 15, 24))
        m = run([0xC5, 0xF1, 0xF5, 0xC2], xmm1=lanes(2, 2, 3, *([0] * 6)),
                xmm2=lanes(2, 4, 5, *([0] * 6)))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 23)
        m = run([0xC4, 0xE2, 0x71, 0x04, 0xC2],
                xmm1=lanes(1, 255, 255, *([0] * 14)),
                xmm2=lanes(1, 0x80, 0x80, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x8000)
        m = run([0xC5, 0xF1, 0xF6, 0xC2], xmm1=lanes(1, *([10] * 16)),
                xmm2=lanes(1, *([7] * 16)))
        self.assertEqual(m.xmm[0], lanes(8, 24, 24))


if __name__ == "__main__":
    unittest.main()
