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



class VexpmovsxzxTests(unittest.TestCase):
    def test_vpmovzxbw_sxbd(self):
        m = run([0xC4, 0xE2, 0x79, 0x30, 0xC2],
                xmm2=lanes(1, 0x80, 0x7F, *([0] * 14)))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x80 | 0x7F << 16)
        m = run([0xC4, 0xE2, 0x79, 0x21, 0xC2],
                xmm2=lanes(1, 0x80, 0x7F, *([0] * 14)))
        self.assertEqual(m.xmm[0], lanes(4, 0xFFFFFF80, 0x7F, 0, 0))

    def test_vpmovzxdq_sxwd(self):
        m = run([0xC4, 0xE2, 0x79, 0x35, 0xC2], xmm2=lanes(4, 0xFFFFFFFF, 3, 0, 0))
        self.assertEqual(m.xmm[0], lanes(8, 0xFFFFFFFF, 3))
        m = run([0xC4, 0xE2, 0x79, 0x23, 0xC2],
                xmm2=lanes(2, 0x8000, 2, *([0] * 6)))
        self.assertEqual(m.xmm[0], lanes(4, 0xFFFF8000, 2, 0, 0))


if __name__ == "__main__":
    unittest.main()
