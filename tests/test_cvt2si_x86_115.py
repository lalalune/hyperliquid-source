"""Scalar float-to-integer conversions in the shared interpreter (#115).

``tools/x86_115.py`` decoded only CVTTSD2SI (F2 0F 2C) of the scalar
float-to-integer family. CVTTSS2SI (F3 0F 2C), CVTSS2SI (F3 0F 2D)
and CVTSD2SI (F2 0F 2D) were undecodable, although the reverse
CVTSI2SS/CVTSI2SD already execute. The CVT forms round to nearest
even (the default MXCSR mode), CVTTSS2SI truncates, REX.W selects a
64-bit destination and otherwise the result lands in a 32-bit
register (zero-extended); NaN and out-of-range inputs give the
indefinite value at the destination width.
"""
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


def step(raw, setup):
    machine = x86_115.Machine(None)
    setup(machine)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class Cvt2siTests(unittest.TestCase):
    def test_cvtsd2si_rounds_to_nearest_even(self):
        # f2 0f 2d c1: cvtsd2si eax, xmm1
        for value, want in ((2.5, 2), (3.5, 4), (-2.5, 0xFFFFFFFE),
                            (-3.7, 0xFFFFFFFC)):
            with self.subTest(value=value):
                machine = step([0xF2, 0x0F, 0x2D, 0xC1], lambda m, v=value: (
                    m.xmm.__setitem__(1, x86_115.to_bits(v)),
                    m.regs.__setitem__(x86_115.RAX, 0xDEADBEEF00000000)))
                self.assertEqual(machine.regs[x86_115.RAX], want)

    def test_cvtsd2si_rexw_64_bit(self):
        # f2 48 0f 2d c1: cvtsd2si rax, xmm1
        machine = step([0xF2, 0x48, 0x0F, 0x2D, 0xC1],
                       lambda m: m.xmm.__setitem__(1, x86_115.to_bits(-3.7)))
        self.assertEqual(machine.regs[x86_115.RAX], (1 << 64) - 4)

    def test_cvtss2si_rounds_and_cvttss2si_truncates(self):
        # f3 0f 2d c1 / f3 0f 2c c1: cvtss2si / cvttss2si eax, xmm1
        setup = lambda m: m.xmm.__setitem__(1, f32(-3.7))  # noqa: E731
        self.assertEqual(step([0xF3, 0x0F, 0x2D, 0xC1], setup)
                         .regs[x86_115.RAX], 0xFFFFFFFC)
        self.assertEqual(step([0xF3, 0x0F, 0x2C, 0xC1], setup)
                         .regs[x86_115.RAX], 0xFFFFFFFD)

    def test_indefinite_on_nan_and_overflow(self):
        for value in (float("nan"), float("inf"), 2147483648.0,
                      -2147483649.0):
            with self.subTest(value=value):
                machine = step([0xF2, 0x0F, 0x2D, 0xC1], lambda m, v=value:
                               m.xmm.__setitem__(1, x86_115.to_bits(v)))
                self.assertEqual(machine.regs[x86_115.RAX], 0x80000000)
        machine = step([0xF3, 0x0F, 0x2C, 0xC1],
                       lambda m: m.xmm.__setitem__(1, f32(float("nan"))))
        self.assertEqual(machine.regs[x86_115.RAX], 0x80000000)


if __name__ == "__main__":
    unittest.main()
