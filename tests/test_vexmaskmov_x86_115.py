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



class VexmaskmovTests(unittest.TestCase):
    def test_load_masked_lanes_zeroed(self):
        mem = lanes(4, 0x11111111, 0x22222222, 0x33333333, 0x44444444)
        m = run([0xC4, 0xE2, 0x71, 0x2C, 0x00],
                xmm1=lanes(4, 0x80000000, 0, 0xFFFFFFFF, 0x7FFFFFFF), mem=mem)
        self.assertEqual(m.xmm[0], lanes(4, 0x11111111, 0, 0x33333333, 0))
        m = run([0xC4, 0xE2, 0xF1, 0x8C, 0x00],
                xmm1=lanes(8, 0, 0x8000000000000000), mem=mem)
        self.assertEqual(m.xmm[0], lanes(8, 0, lanes(4, 0x33333333, 0x44444444)))

    def test_store_only_masked_lanes(self):
        m = run([0xC4, 0xE2, 0x71, 0x2E, 0x00],
                xmm0=lanes(4, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD),
                xmm1=lanes(4, 0, 0x80000000, 0, 0x80000000),
                mem=lanes(4, 1, 2, 3, 4))
        self.assertEqual(m.memory.read(HEAP, 16),
                         lanes(4, 1, 0xBBBBBBBB, 3, 0xDDDDDDDD))
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xC4, 0xE2, 0x71, 0x2C, 0xC2]), 0)


if __name__ == "__main__":
    unittest.main()
