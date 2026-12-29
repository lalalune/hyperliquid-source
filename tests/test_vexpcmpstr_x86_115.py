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



class VexpcmpstrTests(unittest.TestCase):
    def test_istri_equal_any(self):
        # imm 0x40: unsigned bytes, equal-any, polarity +, most-significant index
        src = int.from_bytes(b"hello\x00" + bytes(10), "little")
        needle = int.from_bytes(b"l\x00" + bytes(14), "little")
        m = run([0xC4, 0xE3, 0x79, 0x63, 0xC1, 0x40], xmm0=needle, xmm1=src)
        self.assertEqual(m.regs[1], 3)
        self.assertTrue(m.cf)

    def test_estrm_and_flags(self):
        src = int.from_bytes(b"abcd" + bytes(12), "little")
        m = run([0xC4, 0xE3, 0x79, 0x60, 0xC1, 0x08], xmm0=src, xmm1=src,
                regs={0: 4, 2: 4})
        # imm 0x08: equal-each; lanes past both lengths compare true
        self.assertEqual(m.xmm[0], 0xFFFF)
        self.assertTrue(m.cf)
        self.assertTrue(m.zf)  # mem length 4 < 16


if __name__ == "__main__":
    unittest.main()
