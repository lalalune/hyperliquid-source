"""MINPD in the shared x86 interpreter (#115).

The packed-double arithmetic family in ``tools/x86_115.py`` decoded
and stepped ADDPD/SUBPD/MULPD/DIVPD/MAXPD (66 0F 58/5C/59/5E/5F)
but not MINPD (66 0F 5D), so a ``minpd`` in target code was
undecodable even though its scalar sibling MINSD already executes.
MINPD takes the smaller of each pair of doubles, returning the
second operand when either is NaN or the pair is +0/-0.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, setup):
    machine = x86_115.Machine(None)
    setup(machine)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(machine):
    return (x86_115.to_float(machine.xmm[0] & x86_115.MASK[8]),
            x86_115.to_float(machine.xmm[0] >> 64))


class MinpdTests(unittest.TestCase):
    def test_minpd_takes_smaller_lane(self):
        # 66 0f 5d c1: minpd xmm0, xmm1
        def setup(m):
            m.xmm[0] = x86_115.to_bits(3.5) | x86_115.to_bits(-2.0) << 64
            m.xmm[1] = x86_115.to_bits(1.25) | x86_115.to_bits(7.0) << 64
        self.assertEqual(lanes(step([0x66, 0x0F, 0x5D, 0xC1], setup)),
                         (1.25, -2.0))

    def test_minpd_nan_returns_second_operand(self):
        def setup(m):
            m.xmm[0] = x86_115.to_bits(float("nan")) | x86_115.to_bits(5.0) << 64
            m.xmm[1] = x86_115.to_bits(2.0) | x86_115.to_bits(float("nan")) << 64
        low, high = lanes(step([0x66, 0x0F, 0x5D, 0xC1], setup))
        self.assertEqual(low, 2.0)
        self.assertTrue(high != high)

    def test_minpd_signed_zero_returns_second_operand(self):
        def setup(m):
            m.xmm[0] = x86_115.to_bits(-0.0) | x86_115.to_bits(0.0) << 64
            m.xmm[1] = x86_115.to_bits(0.0) | x86_115.to_bits(-0.0) << 64
        machine = step([0x66, 0x0F, 0x5D, 0xC1], setup)
        self.assertEqual(machine.xmm[0] & x86_115.MASK[8], 0)
        self.assertEqual(machine.xmm[0] >> 64, 1 << 63)


if __name__ == "__main__":
    unittest.main()
