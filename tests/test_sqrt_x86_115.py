import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class SqrtTests(unittest.TestCase):
    def test_decode_the_four_0f_51_forms(self):
        for raw, op, width in (
            ([0x0F, 0x51, 0xC1], "sqrtps", 16),
            ([0x66, 0x0F, 0x51, 0xC1], "sqrtpd", 16),
            ([0xF3, 0x0F, 0x51, 0xC1], "sqrtss", 4),
            ([0xF2, 0x0F, 0x51, 0xC1], "sqrtsd", 8),
        ):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.width), (op, width), hex(raw[0]))

    def test_sqrtss_changes_only_the_low_lane(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(9.0) | (0xBEEF << 32)
        machine.xmm[1] = f32(4.0)
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], f32(2.0) | (0xBEEF << 32))

    def test_sqrtsd_takes_the_low_double(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f64(0.0) | (f32(7.0) << 64)
        machine.xmm[1] = f64(16.0)
        machine.step(x86_115.decode(window([0xF2, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[8], f64(4.0))

    def test_sqrtps_roots_each_single_lane(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0
        machine.xmm[1] = f32(1.0) | f32(4.0) << 32 | f32(9.0) << 64 | f32(16.0) << 96
        machine.step(x86_115.decode(window([0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0],
                         f32(1.0) | f32(2.0) << 32 | f32(3.0) << 64 | f32(4.0) << 96)

    def test_sqrtpd_roots_each_double_lane(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0
        machine.xmm[1] = f64(25.0) | f64(36.0) << 64
        machine.step(x86_115.decode(window([0x66, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], f64(5.0) | f64(6.0) << 64)

    def test_negative_operand_gives_the_indefinite_nan(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = f32(-4.0)
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[4], 0xFFC00000)

        machine.xmm[0] = f64(1.0)
        machine.xmm[1] = f64(-4.0)
        machine.step(x86_115.decode(window([0xF2, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[8], x86_115.INDEFINITE)

    def test_signalling_nan_is_quieted_not_cleared(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = 0x7F800001  # sNaN
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[4], 0x7FC00001)

    def test_negative_zero_keeps_its_sign(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(1.0)
        machine.xmm[1] = 0x80000000  # -0.0f
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x51, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[4], 0x80000000)


if __name__ == "__main__":
    unittest.main()
