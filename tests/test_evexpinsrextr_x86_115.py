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



class EvexpinsrextrTests(unittest.TestCase):
    def test_vpinsrb_and_vinsertps(self):
        m = run([98, 243, 117, 8, 32, 192, 3], xmm1=lanes(1, *range(16)),
                regs={0: 0xAB})
        self.assertEqual(m.xmm[0], lanes(1, 0, 1, 2, 0xAB, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15))
        m = run([98, 243, 117, 8, 33, 194, 16], xmm1=lanes(4, 1, 2, 3, 4),
                xmm2=lanes(4, 10, 20, 30, 40))
        self.assertEqual(m.xmm[0], lanes(4, 1, 10, 3, 4))

    def test_vpextrd_to_gpr(self):
        m = run([98, 243, 125, 8, 22, 200, 2], xmm1=lanes(4, 10, 20, 30, 40))
        self.assertEqual(m.regs[0], 30)


if __name__ == "__main__":
    unittest.main()
