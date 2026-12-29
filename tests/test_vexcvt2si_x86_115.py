import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

HEAP = 0x600000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 16, mem)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class Vexcvt2siTests(unittest.TestCase):
    def test_cvtsi2ss_sd_upper(self):
        m = run([0xC5, 0xF2, 0x2A, 0xC0],
                xmm1=lanes(4, 0, 0x12345678, 0, 0), regs={0: (-3) & 0xFFFFFFFF})
        self.assertEqual(m.xmm[0], lanes(4, f32(-3.0), 0x12345678, 0, 0))
        m = run([0xC4, 0xE1, 0xF3, 0x2A, 0xC0],
                xmm1=lanes(8, 0, 0x2222), regs={0: 9007199254740993})
        self.assertEqual(m.xmm[0], lanes(8, f64(9007199254740992.0), 0x2222))

    def test_cvt_f2si_round_truncate_indefinite(self):
        m = run([0xC5, 0xFA, 0x2D, 0xC1], xmm1=lanes(4, f32(2.5), 0, 0, 0))
        self.assertEqual(m.regs[0], 2)
        m = run([0xC5, 0xFA, 0x2C, 0xC1], xmm1=lanes(4, f32(-1.9), 0, 0, 0))
        self.assertEqual(m.regs[0], (-1) & 0xFFFFFFFF)
        m = run([0xC4, 0xE1, 0xFB, 0x2D, 0xC1],
                xmm1=lanes(8, f64(float("nan")), 0))
        self.assertEqual(m.regs[0], 1 << 63)
        m = run([0xC4, 0xE1, 0xFB, 0x2C, 0xC1], xmm1=lanes(8, f64(-2.9), 0))
        self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFFFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
