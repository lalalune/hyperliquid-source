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



class VexpsignabsTests(unittest.TestCase):
    def test_psign(self):
        m = run([0xC4, 0xE2, 0x71, 0x08, 0xC2],
                xmm1=int.from_bytes(bytes([5, 5, 5, 5] + [0] * 12), "little"),
                xmm2=int.from_bytes(bytes([1, 0, 0xFF, 0x80] + [0] * 12), "little"))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF,
                         int.from_bytes(bytes([5, 0, 0xFB, 0xFB]), "little"))
        m = run([0xC4, 0xE2, 0x71, 0x09, 0xC2],
                xmm1=lanes(2, 7, 7, 0, 0, 0, 0, 0, 0),
                xmm2=lanes(2, -1 & 0xFFFF, 1, 0, 0, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, lanes(2, -7 & 0xFFFF, 7))

    def test_pabs(self):
        m = run([0xC4, 0xE2, 0x79, 0x1C, 0xC1],
                xmm1=int.from_bytes(bytes([0x80, 0xFF, 3, 0x81] + [0] * 12), "little"))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF,
                         int.from_bytes(bytes([0x80, 1, 3, 0x7F]), "little"))
        m = run([0xC4, 0xE2, 0x79, 0x1E, 0xC1],
                xmm1=lanes(4, -5 & 0xFFFFFFFF, 0x80000000, 7, 0))
        self.assertEqual(m.xmm[0], lanes(4, 5, 0x80000000, 7, 0))


if __name__ == "__main__":
    unittest.main()
