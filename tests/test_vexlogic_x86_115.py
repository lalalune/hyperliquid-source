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



class VexlogicTests(unittest.TestCase):
    def test_vandps_vandnps(self):
        m = run([0xC5, 0xF0, 0x54, 0xC2], xmm1=0xFF00FF00FF00FF00FF00FF00FF00FF00,
                xmm2=0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F)
        self.assertEqual(m.xmm[0], 0x0F000F000F000F000F000F000F000F00)
        m = run([0xC5, 0xF0, 0x55, 0xC2], xmm1=0xFF00FF00FF00FF00FF00FF00FF00FF00,
                xmm2=(1 << 128) - 1)
        self.assertEqual(m.xmm[0], 0x00FF00FF00FF00FF00FF00FF00FF00FF)

    def test_vorps_vxorpd_and_ymm_refused(self):
        m = run([0xC5, 0xF0, 0x56, 0xC2], xmm1=0xF0, xmm2=0x0F)
        self.assertEqual(m.xmm[0], 0xFF)
        m = run([0xC5, 0xF1, 0x57, 0xC2], xmm1=(1 << 128) - 1, xmm2=(1 << 128) - 1)
        self.assertEqual(m.xmm[0], 0)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xC5, 0xF4, 0x54, 0xC2]), 0)


if __name__ == "__main__":
    unittest.main()
