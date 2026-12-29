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



class VexunpckTests(unittest.TestCase):
    def test_vunpcklps_hps(self):
        a, b = lanes(4, 1, 2, 3, 4), lanes(4, 10, 20, 30, 40)
        m = run([0xC5, 0xF0, 0x14, 0xC2], xmm1=a, xmm2=b)
        self.assertEqual(m.xmm[0], lanes(4, 1, 10, 2, 20))
        m = run([0xC5, 0xF0, 0x15, 0xC2], xmm1=a, xmm2=b)
        self.assertEqual(m.xmm[0], lanes(4, 3, 30, 4, 40))

    def test_vunpcklpd_hpd(self):
        a, b = lanes(8, 1, 2), lanes(8, 10, 20)
        m = run([0xC5, 0xF1, 0x14, 0xC2], xmm1=a, xmm2=b)
        self.assertEqual(m.xmm[0], lanes(8, 1, 10))
        m = run([0xC5, 0xF1, 0x15, 0xC2], xmm1=a, xmm2=b)
        self.assertEqual(m.xmm[0], lanes(8, 2, 20))


if __name__ == "__main__":
    unittest.main()
