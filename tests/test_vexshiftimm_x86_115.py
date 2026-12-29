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



class VexshiftimmTests(unittest.TestCase):
    def test_vpsrlw_sraw_llq(self):
        m = run([0xC5, 0xF9, 0x71, 0xD2, 0x03],
                xmm2=lanes(2, 0x8000, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x1000)
        m = run([0xC5, 0xF9, 0x71, 0xE2, 0x03],
                xmm2=lanes(2, 0x8000, *([0] * 7)))
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xF000)
        m = run([0xC5, 0xF9, 0x73, 0xF2, 0x03], xmm2=lanes(8, 1, 2))
        self.assertEqual(m.xmm[0], lanes(8, 8, 16))

    def test_vpsrldq_lldq_over(self):
        m = run([0xC5, 0xF9, 0x73, 0xDA, 0x03], xmm2=lanes(1, *range(16)))
        self.assertEqual(m.xmm[0] & 0xFF, 3)
        m = run([0xC5, 0xF9, 0x73, 0xFA, 0x10], xmm2=lanes(1, *range(16)))
        self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
