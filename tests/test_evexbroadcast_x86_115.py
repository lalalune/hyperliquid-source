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



class EvexbroadcastTests(unittest.TestCase):
    def test_vpbroadcastb_from_gpr(self):
        m = run([98, 242, 125, 8, 122, 192], regs={0: 0xAB})
        self.assertEqual(m.xmm[0], lanes(1, *([0xAB] * 16)))

    def test_vbroadcastss_and_vpbroadcastq(self):
        m = run([98, 242, 125, 8, 24, 193], xmm1=singles(3.5, 0, 0, 0))
        self.assertEqual(m.xmm[0], singles(3.5, 3.5, 3.5, 3.5))
        m = run([98, 242, 253, 8, 124, 192], regs={0: 0x1122334455667788})
        self.assertEqual(m.xmm[0], lanes(8, 0x1122334455667788, 0x1122334455667788))


if __name__ == "__main__":
    unittest.main()
