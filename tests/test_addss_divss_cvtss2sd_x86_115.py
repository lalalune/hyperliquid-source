import math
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


class SingleArithTests(unittest.TestCase):
    def test_decode_f3_0f_58_and_5e_are_scalar_single(self):
        self.assertEqual(x86_115.decode(window([0xF3, 0x0F, 0x58, 0xC1]), 0).op, "addss")
        self.assertEqual(x86_115.decode(window([0xF3, 0x0F, 0x5E, 0xC1]), 0).op, "divss")
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x58, 0xC1]), 0).op, "addpd")

    def test_addss_keeps_the_upper_lanes(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x12345678 << 32 | f32(1.5)
        machine.xmm[1] = f32(2.25)
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x58, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, f32(3.75))
        self.assertEqual(machine.xmm[0] >> 32, 0x12345678)

    def test_divss_by_zero_is_infinite(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = f32(7.0)
        machine.xmm[1] = f32(0.0)
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x5E, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7F800000)



class Cvtss2sdTests(unittest.TestCase):
    def test_decode_f3_0f_5a_is_cvtss2sd(self):
        row = x86_115.decode(window([0xF3, 0x0F, 0x5A, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("cvtss2sd", 4, 4))

    def test_widens_a_single_to_a_double_keeping_the_upper_qword(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xAAAAAAAAAAAAAAAA0000000000000000
        machine.xmm[1] = f32(1.5)
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x5A, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), 0x3FF8000000000000)
        self.assertEqual(machine.xmm[0] >> 64, 0xAAAAAAAAAAAAAAAA)

    def test_single_infinity_and_nan_widen(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0
        machine.xmm[1] = f32(float("-inf"))
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x5A, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), 0xFFF0000000000000)
        machine.xmm[0] = 0
        machine.xmm[1] = 0x7FC00001
        machine.step(x86_115.decode(window([0xF3, 0x0F, 0x5A, 0xC1]), 0))
        bits = machine.xmm[0] & ((1 << 64) - 1)
        self.assertTrue(math.isnan(struct.unpack("<d", struct.pack("<Q", bits))[0]))



if __name__ == "__main__":
    unittest.main()
