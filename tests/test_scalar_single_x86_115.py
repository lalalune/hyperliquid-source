import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

import struct


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class ScalarSingleTests(unittest.TestCase):
    """F3 0F 59/5C/5D/5F (MULSS/SUBSS/MINSS/MAXSS) were
    undecodable in the shared interpreter, although the scalar
    double forms and ADDSS/DIVSS decode. Only the low dword of
    the destination changes; MINSS/MAXSS return the second
    operand when either side is NaN or the values compare equal,
    quieting a signalling NaN."""

    def run_op(self, opcode, left, right):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xDEADBEEF << 32 | left
        machine.xmm[1] = right
        machine.step(decode(bytes([0xF3, 0x0F, opcode, 0xC1])))
        self.assertEqual(machine.xmm[0] >> 32, 0xDEADBEEF)
        return machine.xmm[0] & 0xFFFFFFFF

    def test_arithmetic(self):
        self.assertEqual(self.run_op(0x5C, f32(5.5), f32(2.0)), f32(3.5))
        self.assertEqual(self.run_op(0x59, f32(5.5), f32(2.0)), f32(11.0))
        self.assertEqual(self.run_op(0x5D, f32(5.5), f32(2.0)), f32(2.0))
        self.assertEqual(self.run_op(0x5F, f32(5.5), f32(2.0)), f32(5.5))

    def test_min_max_nan_and_zero(self):
        snan = 0x7F800001
        self.assertEqual(self.run_op(0x5D, f32(1.0), snan), snan | 0x400000)
        self.assertEqual(self.run_op(0x5F, snan, f32(2.0)), f32(2.0))
        self.assertEqual(self.run_op(0x5D, f32(0.0), f32(-0.0)), f32(-0.0))
        self.assertEqual(self.run_op(0x5F, f32(-0.0), f32(0.0)), f32(0.0))


if __name__ == "__main__":
    unittest.main()
