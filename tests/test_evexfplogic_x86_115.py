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


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])



class EvexfplogicTests(unittest.TestCase):
    def test_vandps_vandnps(self):
        m = run([98, 241, 116, 8, 84, 194], xmm1=lanes(4, 0xFF00FF00, 0xF0F0F0F0, 1, 0),
                xmm2=lanes(4, 0x0F0F0F0F, 0xFF00FF00, 3, 5))
        self.assertEqual(m.xmm[0], lanes(4, 0x0F000F00, 0xF000F000, 1, 0))
        m = run([98, 241, 116, 8, 85, 194], xmm1=lanes(4, 0xFF00FF00, 0, 0, 0),
                xmm2=lanes(4, 0xFFFFFFFF, 0, 0, 0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x00FF00FF)

    def test_vxorpd(self):
        m = run([98, 241, 245, 8, 87, 194], xmm1=(1 << 128) - 1, xmm2=0)
        self.assertEqual(m.xmm[0], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
