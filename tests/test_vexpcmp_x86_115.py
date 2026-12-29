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



class VexpcmpTests(unittest.TestCase):
    def test_vpcmpeqb_q(self):
        m = run([0xC5, 0xF1, 0x74, 0xC2], xmm1=lanes(1, 1, 2, *([0] * 14)),
                xmm2=lanes(1, 1, 3, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFF)
        m = run([0xC4, 0xE2, 0x71, 0x29, 0xC2], xmm1=lanes(8, 5, 6),
                xmm2=lanes(8, 5, 7))
        self.assertEqual(m.xmm[0], lanes(8, (1 << 64) - 1, 0))

    def test_vpcmpgtb_q_signed(self):
        m = run([0xC5, 0xF1, 0x64, 0xC2], xmm1=lanes(1, 0xFF, 2, *([0] * 14)),
                xmm2=lanes(1, 1, 1, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFF00)
        m = run([0xC4, 0xE2, 0x71, 0x37, 0xC2],
                xmm1=lanes(8, (1 << 64) - 1, 2), xmm2=lanes(8, 1, 1))
        self.assertEqual(m.xmm[0], lanes(8, 0, (1 << 64) - 1))


if __name__ == "__main__":
    unittest.main()
