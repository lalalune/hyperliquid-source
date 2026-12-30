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



class XopshiftTests(unittest.TestCase):
    def test_vpshab_signed_counts(self):
        m = run([143, 233, 104, 152, 193], xmm1=lanes(1, 3, -8, 5, 1, *([0] * 12)),
                xmm2=lanes(1, 1, -1, 0, 100, *([0] * 12)))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, lanes(1, 6, -4, 5, 0))

    def test_vpshlw_logical_right(self):
        m = run([143, 233, 104, 149, 193], xmm1=lanes(2, 0x8000, 16, 0, 0, 0, 0, 0, 0),
                xmm2=lanes(2, -1, 2, 0, 0, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, lanes(2, 0x4000, 64))


if __name__ == "__main__":
    unittest.main()
