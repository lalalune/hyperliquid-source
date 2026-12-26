import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_fold_scale_115)


def f32(*lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def run(module, hex_bytes, xmm):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    for reg, value in xmm.items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class RsqrtRcpTests(unittest.TestCase):
    def test_decode_family_and_reject_undefined(self):
        cases = {"0f52c1": ("rsqrtps", 16), "f30f52c1": ("rsqrtss", 4),
                 "0f53c1": ("rcpps", 16), "f30f53c1": ("rcpss", 4),
                 "440f52c1": ("rsqrtps", 16),   # rsqrtps xmm8, xmm1
                 "f3410f53c1": ("rcpss", 4)}    # rcpss xmm0, xmm9
        for module in MODULES:
            for hex_bytes, want in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), want,
                                 (module.__name__, hex_bytes))
            # The 66 and F2 forms of 0F 52/53 are #UD.
            for hex_bytes in ("660f52c1", "f20f52c1",
                              "660f53c1", "f20f53c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring sqrtps still decodes.
            data = bytes.fromhex("0f51c1") + b"\x00" * 8
            row = module.decode(lambda va, count: data[:count], 0)
            self.assertEqual(row.op, "sqrtps", module.__name__)

    def test_packed_lanes(self):
        for module in MODULES:
            _, m = run(module, "0f52c1",
                       {1: f32(1.0, 4.0, 0.25, 16.0)})
            self.assertEqual(m.xmm[0], f32(1.0, 0.5, 2.0, 0.25),
                             module.__name__)
            _, m = run(module, "0f53c1",
                       {1: f32(1.0, 2.0, 4.0, -8.0)})
            self.assertEqual(m.xmm[0], f32(1.0, 0.5, 0.25, -0.125),
                             module.__name__)

    def test_scalar_preserves_upper_and_poles(self):
        for module in MODULES:
            dest = f32(9.0, 8.0, 7.0, 6.0)
            _, m = run(module, "f30f52c1", {0: dest, 1: f32(4.0)})
            self.assertEqual(m.xmm[0], f32(0.5, 8.0, 7.0, 6.0),
                             module.__name__)
            _, m = run(module, "f30f52c1", {1: f32(-1.0)})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFC00000,
                             module.__name__)
            _, m = run(module, "f30f52c1", {1: f32(0.0)})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)
            _, m = run(module, "f30f53c1", {1: 0x80000000})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFF800000,
                             module.__name__)
            _, m = run(module, "f30f53c1", {1: 0x7F800001})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001,
                             module.__name__)
            # Reciprocal of the smallest subnormal overflows
            # float32: signed infinity, not an OverflowError.
            _, m = run(module, "f30f53c1", {1: 0x00000001})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)
            _, m = run(module, "f30f53c1", {1: 0x80000001})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFF800000,
                             module.__name__)
            _, m = run(module, "0f53c1", {1: 0x00000001})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000,
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
