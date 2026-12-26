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


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class CvtToIntTests(unittest.TestCase):
    """F3 0F 2C/2D (CVTTSS2SI/CVTSS2SI) and F2 0F 2D (CVTSD2SI)
    were undecodable in the shared interpreter; only the
    truncating double form F2 0F 2C decoded. The 2D forms round
    to nearest even, and NaN or out-of-range inputs give the
    integer indefinite value at the destination width."""

    def run_op(self, data, source):
        machine = x86_115.Machine(None)
        machine.xmm[1] = source
        machine.step(decode(data))
        return machine.regs[x86_115.RAX]

    def test_ss_forms(self):
        self.assertEqual(self.run_op(bytes([0xF3, 0x0F, 0x2C, 0xC1]), f32(3.7)), 3)
        self.assertEqual(self.run_op(bytes([0xF3, 0x0F, 0x2D, 0xC1]), f32(3.7)), 4)
        self.assertEqual(self.run_op(bytes([0xF3, 0x0F, 0x2D, 0xC1]), f32(2.5)), 2)
        self.assertEqual(self.run_op(bytes([0xF3, 0x0F, 0x2D, 0xC1]), f32(3.5)), 4)

    def test_sd_rounding_and_widths(self):
        self.assertEqual(self.run_op(bytes([0xF2, 0x0F, 0x2D, 0xC1]), f64(-2.5)),
                         (-2) & 0xFFFFFFFF)
        self.assertEqual(
            self.run_op(bytes([0xF2, 0x48, 0x0F, 0x2D, 0xC1]), f64(5000000000.4)),
            5000000000)

    def test_indefinite(self):
        self.assertEqual(self.run_op(bytes([0xF3, 0x0F, 0x2C, 0xC1]), 0x7FC00000),
                         0x80000000)
        self.assertEqual(
            self.run_op(bytes([0xF3, 0x48, 0x0F, 0x2D, 0xC1]), f32(1e30)),
            1 << 63)


if __name__ == "__main__":
    unittest.main()
