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


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None, kregs=None, mxcsr=None):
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
    if kregs is not None:
        machine.kregs = list(kregs)
    if mxcsr is not None:
        machine.mxcsr = mxcsr
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class AmxtileTests(unittest.TestCase):
    def test_ldtilecfg_decodes_and_halts(self):
        row = x86_115.decode(window([0xC4, 0xE2, 0x78, 0x49, 0x00]), 0)
        self.assertEqual((row.op, row.size), ("ldtilecfg", 5))
        with self.assertRaises(x86_115.Halt):
            run([0xC4, 0xE2, 0x78, 0x49, 0x00], mem=0)

    def test_tilezero_and_tilerelease_decode(self):
        row = x86_115.decode(window([0xC4, 0xE2, 0x7B, 0x49, 0xC8]), 0)
        self.assertEqual(row.op, "tilezero")
        row = x86_115.decode(window([0xC4, 0xE2, 0x78, 0x49, 0xC0]), 0)
        self.assertEqual(row.op, "tilerelease")
        with self.assertRaises(x86_115.Halt):
            run([0xC4, 0xE2, 0x7B, 0x49, 0xC8])


if __name__ == "__main__":
    unittest.main()
