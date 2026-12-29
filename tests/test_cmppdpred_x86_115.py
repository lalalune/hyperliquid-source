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


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))



def dbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


NAN = 0x7FF8000000000000
ALL = (1 << 64) - 1


class CmppdpredTests(unittest.TestCase):
    def cmp(self, pred, left, right):
        return run([0x66, 0x0F, 0xC2, 0xC1, pred],
                   xmm0=lanes(8, *left), xmm1=lanes(8, *right)).xmm[0]

    def test_eq_lt_le(self):
        self.assertEqual(self.cmp(0, (dbits(1.0), dbits(2.0)),
                                  (dbits(1.0), dbits(3.0))), lanes(8, ALL, 0))
        self.assertEqual(self.cmp(1, (dbits(1.0), dbits(2.0)),
                                  (dbits(2.0), dbits(1.0))), lanes(8, ALL, 0))
        self.assertEqual(self.cmp(2, (dbits(2.0), dbits(2.0)),
                                  (dbits(2.0), dbits(1.0))), lanes(8, ALL, 0))

    def test_unordered_and_negations(self):
        left, right = (NAN, dbits(1.0)), (dbits(1.0), dbits(1.0))
        self.assertEqual(self.cmp(3, left, right), lanes(8, ALL, 0))   # unord
        self.assertEqual(self.cmp(4, left, right), lanes(8, ALL, 0))   # neq
        self.assertEqual(self.cmp(7, left, right), lanes(8, 0, ALL))   # ord
        self.assertEqual(self.cmp(6, (dbits(1.0), dbits(2.0)),
                                  (dbits(2.0), dbits(1.0))), lanes(8, 0, ALL))  # nle
        self.assertEqual(self.cmp(5, (dbits(1.0), dbits(2.0)),
                                  (dbits(2.0), dbits(1.0))), lanes(8, 0, ALL))  # nlt

    def test_imm8_high_bits_ignored(self):
        self.assertEqual(self.cmp(0x0A, (dbits(2.0), dbits(2.0)),
                                  (dbits(2.0), dbits(1.0))), lanes(8, ALL, 0))


if __name__ == "__main__":
    unittest.main()
