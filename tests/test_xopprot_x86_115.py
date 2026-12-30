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


def f16(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


def halves(*values):
    return lanes(2, *[f16(v) for v in values])



class XopprotTests(unittest.TestCase):
    def test_vprotb_variable_count_in_vvvv(self):
        m = run([143, 233, 104, 144, 193],
                xmm1=lanes(1, 0x81, 0x03, *([0] * 14)),
                xmm2=lanes(1, 1, 2, *([0] * 14)))
        self.assertEqual(m.xmm[0], lanes(1, 0x03, 0x0C, *([0] * 14)))

    def test_vprotw_imm(self):
        m = run([143, 232, 120, 193, 194, 3],
                xmm2=lanes(2, 0x8001, 1, *([0] * 6)))
        self.assertEqual(m.xmm[0], lanes(2, 0x000C, 8, *([0] * 6)))


if __name__ == "__main__":
    unittest.main()
