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



class VexpaddsubTests(unittest.TestCase):
    def test_vpaddb_w_d_q_wrap(self):
        m = run([0xC5, 0xF1, 0xFC, 0xC2], xmm1=lanes(1, 200, *([0] * 15)),
                xmm2=lanes(1, 100, *([0] * 15)))
        self.assertEqual(m.xmm[0] & 0xFF, 44)
        m = run([0xC5, 0xF1, 0xD4, 0xC2], xmm1=lanes(8, (1 << 64) - 1, 5),
                xmm2=lanes(8, 2, 7))
        self.assertEqual(m.xmm[0], lanes(8, 1, 12))

    def test_vpsubb_q(self):
        m = run([0xC5, 0xF1, 0xF8, 0xC2], xmm1=lanes(1, 0, *([0] * 15)),
                xmm2=lanes(1, 1, *([0] * 15)))
        self.assertEqual(m.xmm[0] & 0xFF, 0xFF)
        m = run([0xC5, 0xF1, 0xFB, 0xC2], xmm1=lanes(8, 5, 5), xmm2=lanes(8, 7, 5))
        self.assertEqual(m.xmm[0], lanes(8, (1 << 64) - 2, 0))


if __name__ == "__main__":
    unittest.main()
