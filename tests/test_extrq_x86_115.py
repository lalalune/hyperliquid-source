import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def singles(*values):
    return sum(struct.unpack("<I", struct.pack("<f", value))[0] << (32 * index)
               for index, value in enumerate(values))


def doubles(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * index)
               for index, value in enumerate(values))


class ExtrqTests(unittest.TestCase):
    def test_extrq_immediate(self):
        # 66 0f 78 c0 08 04: extrq xmm0, 8, 4
        got = run([0x66, 0x0F, 0x78, 0xC0, 8, 4],
                  0x0123456789ABCDEF).xmm[0]
        self.assertEqual(got, 0xDE)
        # length zero means the whole low quadword
        got = run([0x66, 0x0F, 0x78, 0xC0, 0, 0],
                  0x0123456789ABCDEF | 0xFF << 64).xmm[0]
        self.assertEqual(got, 0x0123456789ABCDEF)

    def test_extrq_register_control(self):
        # 66 0f 79 c1: extrq xmm0, xmm1 (length 8, index 4 in xmm1)
        got = run([0x66, 0x0F, 0x79, 0xC1],
                  0x0123456789ABCDEF, 8 | 4 << 8).xmm[0]
        self.assertEqual(got, 0xDE)

    def test_insertq_immediate_and_register(self):
        # f2 0f 78 c1 08 04: insertq xmm0, xmm1, 8, 4
        got = run([0xF2, 0x0F, 0x78, 0xC1, 8, 4],
                  0xFF00, 0xAB).xmm[0]
        self.assertEqual(got, 0xFAB0)
        # f2 0f 79 c1: insertq xmm0, xmm1 (length/index in xmm1[77:64])
        control = 0xAB | (8 | 4 << 8) << 64
        got = run([0xF2, 0x0F, 0x79, 0xC1], 0xFF00, control).xmm[0]
        self.assertEqual(got, 0xFAB0)


if __name__ == "__main__":
    unittest.main()
