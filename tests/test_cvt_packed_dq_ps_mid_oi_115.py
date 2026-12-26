import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (mid_market_order_builder_115, oi_fold_scale_115)
POISON = 0x112233445566778899AABBCCDDEEFF00


def lanes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def run(module, hex_bytes, xmm1):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [POISON] * 16
    machine.memory = None
    machine.xmm[1] = xmm1
    machine.step(row)
    return row, machine.xmm[0]


class CvtPackedDqPsTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "0f5bc1": "cvtdq2ps",    # cvtdq2ps xmm0, xmm1
            "660f5bc1": "cvtps2dq",  # cvtps2dq xmm0, xmm1
            "f30f5bc1": "cvttps2dq",  # cvttps2dq xmm0, xmm1
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # F2 0F 5B is #UD and must stay undecodable.
            data = bytes.fromhex("f20f5bc1") + b"\x00" * 8
            with self.assertRaises(Exception):
                module.decode(lambda va, count: data[:count], 0)

    def test_cvtdq2ps(self):
        # Ties-to-even on 16777217, extremes saturate to 2^31.
        src = lanes([16777217, -16777217, 2147483647, -2147483648])
        want = lanes([0x4B800000, 0xCB800000, 0x4F000000, 0xCF000000])
        for module in MODULES:
            _, got = run(module, "0f5bc1", src)
            self.assertEqual(got, want, module.__name__)

    def test_cvtps2dq_rounds_ties_even(self):
        src = lanes([f32(2.5), f32(3.5), f32(-2.5), f32(2147483648.0)])
        want = lanes([2, 4, -2, 0x80000000])
        for module in MODULES:
            _, got = run(module, "660f5bc1", src)
            self.assertEqual(got, want, module.__name__)

    def test_cvttps2dq_truncates(self):
        src = lanes([f32(2.9), f32(-2.9), 0x7FC00001, 0x7F800000])
        want = lanes([2, -2, 0x80000000, 0x80000000])
        for module in MODULES:
            _, got = run(module, "f30f5bc1", src)
            self.assertEqual(got, want, module.__name__)


if __name__ == "__main__":
    unittest.main()
