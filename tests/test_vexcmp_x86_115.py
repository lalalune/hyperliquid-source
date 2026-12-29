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



class VexcmpTests(unittest.TestCase):
    def test_vcmpps_gt_and_unord(self):
        a = lanes(4, f32(2.0), f32(1.0), 0x7FC00000, f32(3.0))
        b = lanes(4, f32(1.0), f32(1.0), f32(1.0), 0x7FC00000)
        m = run([0xC5, 0xF0, 0xC2, 0xC2, 0x0E], xmm1=a, xmm2=b)  # GT
        self.assertEqual(m.xmm[0], lanes(4, 0xFFFFFFFF, 0, 0, 0))
        m = run([0xC5, 0xF0, 0xC2, 0xC2, 0x03], xmm1=a, xmm2=b)  # UNORD
        self.assertEqual(m.xmm[0], lanes(4, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF))

    def test_vcmppd_ge_and_vcmpss_upper(self):
        m = run([0xC5, 0xF1, 0xC2, 0xC2, 0x0D],
                xmm1=lanes(8, f64(2.0), f64(1.0)), xmm2=lanes(8, f64(2.0), f64(2.0)))
        self.assertEqual(m.xmm[0], lanes(8, (1 << 64) - 1, 0))
        m = run([0xC5, 0xF2, 0xC2, 0xC2, 0x07],
                xmm1=lanes(4, 0x7FC00000, 0xAAAAAAAA, 0, 0),
                xmm2=lanes(4, f32(1.0), 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(4, 0, 0xAAAAAAAA, 0, 0))


if __name__ == "__main__":
    unittest.main()
