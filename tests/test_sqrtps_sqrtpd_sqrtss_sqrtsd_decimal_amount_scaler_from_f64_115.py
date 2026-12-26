import math
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)


def machine(module):
    """Machine over an image whose first byte is ModRM 0xc1 (xmm0, xmm1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = 0xC1
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(m, wide16=False, rep=0):
    insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, (0x0F, 0x51), 32, 0, 0x1000)


class SqrtTests(unittest.TestCase):
    """SQRTPS/SQRTPD/SQRTSS/SQRTSD (0F 51) in both decimal evaluators.

    Both tools model the neighbouring two-byte forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but every 0F 51 form
    fell through to the shared evaluator, which refuses it as not
    modelled.  The packed forms take the IEEE square root of each
    lane; the scalar forms replace only the low lane and keep the
    destination's upper lanes.  NaN sources are quieted, negative
    nonzero sources yield the indefinite QNaN, sqrt(-0) is -0.
    """

    def test_sqrtps_packed_single(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(range(16))
                m.xmm[1] = struct.pack("<4f", 4.0, 9.0, 2.0, 0.25)
                run(m)  # sqrtps xmm0, xmm1
                self.assertEqual(m.xmm[0], struct.pack(
                    "<4f", 2.0, 3.0, math.sqrt(2.0), 0.5))

    def test_sqrtpd_packed_double(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(range(16))
                m.xmm[1] = struct.pack("<2d", 16.0, 3.0)
                run(m, wide16=True)  # sqrtpd xmm0, xmm1
                self.assertEqual(m.xmm[0], struct.pack(
                    "<2d", 4.0, math.sqrt(3.0)))

    def test_sqrtss_scalar_keeps_upper_lanes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<4f", 7.0, 8.0, 9.0, 10.0)
                m.xmm[1] = struct.pack("<4f", 2.0, 0.0, 0.0, 0.0)
                run(m, rep=0xF3)  # sqrtss xmm0, xmm1
                self.assertEqual(m.xmm[0], struct.pack(
                    "<4f", math.sqrt(2.0), 8.0, 9.0, 10.0))

    def test_sqrtsd_scalar_keeps_upper_lane(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<2d", 7.0, 8.0)
                m.xmm[1] = struct.pack("<2d", 2.0, 0.0)
                run(m, rep=0xF2)  # sqrtsd xmm0, xmm1
                self.assertEqual(m.xmm[0], struct.pack(
                    "<2d", math.sqrt(2.0), 8.0))

    def test_special_values_single(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                lanes = [0x80000000, 0xBF800000, 0x7F800000, 0x7FA00001]
                m.xmm[1] = struct.pack("<4I", *lanes)
                run(m)  # sqrt(-0), sqrt(-1), sqrt(+inf), sqrt(sNaN)
                self.assertEqual(m.xmm[0], struct.pack(
                    "<4I", 0x80000000, 0xFFC00000, 0x7F800000, 0x7FE00001))

    def test_special_values_double(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                lanes = [0xFFF0000000000000, 0x7FF0000000000001]
                m.xmm[1] = struct.pack("<2Q", *lanes)
                run(m, wide16=True)  # sqrt(-inf), sqrt(sNaN)
                self.assertEqual(m.xmm[0], struct.pack(
                    "<2Q", 0xFFF8000000000000, 0x7FF8000000000001))

    def test_unknown_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(range(16))
                m.xmm[1] = None
                run(m)
                self.assertIsNone(m.xmm[0])

    def test_andps_sibling_still_works(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(range(16))
                m.xmm[1] = bytes([0xFF] * 16)
                insn = types.SimpleNamespace(modrm=0, rex=0, rep=0,
                                             wide16=False, va=0x1000,
                                             size=3, off=0)
                m.two_byte(insn, (0x0F, 0x54), 32, 0, 0x1000)
                self.assertEqual(m.xmm[0], bytes(range(16)))


if __name__ == "__main__":
    unittest.main()
