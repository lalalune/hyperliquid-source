import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115  # noqa: E402
import order_price_shape_115  # noqa: E402

MODULES = (oi_price_gate_115, order_price_shape_115)


def pack(lanes):
    return sum((lane & 0xFFFFFFFF) << (32 * i)
               for i, lane in enumerate(lanes))


def run(module, hex_bytes, xmm):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    for reg, value in xmm.items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class CvtDqPsTests(unittest.TestCase):
    def test_decode_family_and_reject_bad_prefixes(self):
        cases = {"0f5bc1": "cvtdq2ps", "660f5bc1": "cvtps2dq",
                 "f30f5bc1": "cvttps2dq",
                 "440f5bc1": "cvtdq2ps",    # xmm8, xmm1 (REX.R)
                 "66410f5bc1": "cvtps2dq",   # xmm0, xmm9 (REX.B)
                 "f30f5b01": "cvttps2dq"}    # xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # F2 0F 5B is not an instruction in this family, and
            # 66+F3 together select none of the three forms.
            for hex_bytes in ("f20f5bc1", "66f30f5bc1", "f3660f5bc1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring precision conversions still decode.
            for hex_bytes, op in (("660f5ac1", "cvtpd2ps"),
                                  ("0f5ac1", "cvtps2pd")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_packed_convert_step(self):
        # float32 lanes 1.5, 2.5, -1.5, -2.5: round-to-nearest-even
        # gives 2, 2, -2, -2 while truncation gives 1, 2, -1, -2.
        floats = pack([0x3FC00000, 0x40200000,
                       0xBFC00000, 0xC0200000])
        # int32 lanes -1, 16777217 (rounds to 2**24 as float32),
        # INT32_MIN, INT32_MAX (rounds to 2**31 as float32).
        ints = pack([0xFFFFFFFF, 16777217, 0x80000000, 0x7FFFFFFF])
        # NaN, +inf, -2**31 (valid), +2**31 (out of range).
        edge = pack([0x7FC00000, 0x7F800000,
                     0xCF000000, 0x4F000000])
        expected = {
            ("0f5bc1", ints): pack([0xBF800000, 0x4B800000,
                                     0xCF000000, 0x4F000000]),
            ("660f5bc1", floats): pack([2, 2, -2, -2]),
            ("f30f5bc1", floats): pack([1, 2, -1, -2]),
            ("660f5bc1", edge): pack([0x80000000, 0x80000000,
                                       0x80000000, 0x80000000]),
            ("f30f5bc1", edge): pack([0x80000000, 0x80000000,
                                       0x80000000, 0x80000000]),
        }
        for module in MODULES:
            for (hex_bytes, source), want in expected.items():
                _, m = run(module, hex_bytes, {0: 0, 1: source})
                self.assertEqual(m.xmm[0], want,
                                 (module.__name__, hex_bytes))
                self.assertTrue(m.cf and m.zf and m.sf and m.of
                                and m.pf, module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410f5bc1", {0: 0, 9: floats})
            self.assertEqual(m.xmm[0], pack([2, 2, -2, -2]),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
