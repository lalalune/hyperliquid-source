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



class VexpinsrextrTests(unittest.TestCase):
    def test_vpinsrb_d_q(self):
        m = run([0xC4, 0xE3, 0x71, 0x20, 0xC0, 0x03], xmm1=0, regs={0: 0xAB})
        self.assertEqual(m.xmm[0], 0xAB << 24)
        m = run([0xC4, 0xE3, 0x71, 0x22, 0xC0, 0x01],
                xmm1=lanes(4, 1, 2, 3, 4), regs={0: 99})
        self.assertEqual(m.xmm[0], lanes(4, 1, 99, 3, 4))
        m = run([0xC4, 0xE3, 0xF1, 0x22, 0xC0, 0x01],
                xmm1=lanes(8, 1, 2), regs={0: 99})
        self.assertEqual(m.xmm[0], lanes(8, 1, 99))

    def test_vpextrb_d_q_extractps_insertps(self):
        src = lanes(1, *range(16))
        m = run([0xC4, 0xE3, 0x79, 0x14, 0xD0, 0x05], xmm2=src)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 5)
        m = run([0xC4, 0xE3, 0xF9, 0x16, 0xD0, 0x01], xmm2=lanes(8, 11, 22))
        self.assertEqual(m.regs[0], 22)
        m = run([0xC4, 0xE3, 0x79, 0x17, 0xD0, 0x03], xmm2=lanes(4, 1, 2, 3, 4))
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 4)
        m = run([0xC4, 0xE3, 0x71, 0x21, 0xC2, 0xAA],
                xmm1=lanes(4, 1, 2, 3, 4), xmm2=lanes(4, 10, 20, 30, 40))
        self.assertEqual(m.xmm[0], lanes(4, 1, 0, 30, 0))


if __name__ == "__main__":
    unittest.main()
