import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack(low, high):
    return bits(low) | bits(high) << 64


def run(module, hex_bytes, xmm=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class PackedDoubleArithTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "660f58c1": "addpd", "660f59c1": "mulpd",
            "660f5cc1": "subpd", "660f5dc1": "minpd",
            "660f5ec1": "divpd", "660f5fc1": "maxpd",
            "66440f58c1": "addpd",   # addpd xmm8, xmm1 (REX.R)
            "66410f5fc1": "maxpd",   # maxpd xmm0, xmm9 (REX.B)
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare 0F 58 is packed-single, not packed-double; the
            # F2/F3 forms stay scalar and are never claimed as *pd.
            data = bytes.fromhex("0f58c1") + b"\x00" * 8
            with self.assertRaises(module.EvidenceError,
                                   msg=module.__name__):
                module.decode(lambda va, count: data[:count], 0)
            for hex_bytes, op in (("f20f58c1", "addsd"),
                                  ("f30f58c1", "addss")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, (module.__name__, hex_bytes))

    def test_arithmetic_lanes(self):
        for module in MODULES:
            _, machine = run(module, "660f58c1",
                             xmm={0: pack(1.5, -2.0), 1: pack(0.25, 3.0)})
            self.assertEqual(machine.xmm[0], pack(1.75, 1.0),
                             module.__name__)
            _, machine = run(module, "660f59c1",
                             xmm={0: pack(1.5, -2.0), 1: pack(4.0, 3.0)})
            self.assertEqual(machine.xmm[0], pack(6.0, -6.0),
                             module.__name__)
            # Existing subpd still steps through the shared branch.
            _, machine = run(module, "660f5cc1",
                             xmm={0: pack(1.5, -2.0), 1: pack(0.5, 3.0)})
            self.assertEqual(machine.xmm[0], pack(1.0, -5.0),
                             module.__name__)
            _, machine = run(module, "660f5ec1",
                             xmm={0: pack(7.0, -9.0), 1: pack(2.0, 4.0)})
            self.assertEqual(machine.xmm[0], pack(3.5, -2.25),
                             module.__name__)

    def test_min_max_and_divide_by_zero(self):
        for module in MODULES:
            _, machine = run(module, "660f5dc1",
                             xmm={0: pack(1.5, -2.0), 1: pack(0.25, 3.0)})
            self.assertEqual(machine.xmm[0], pack(0.25, -2.0),
                             module.__name__)
            _, machine = run(module, "660f5fc1",
                             xmm={0: pack(1.5, -2.0), 1: pack(0.25, 3.0)})
            self.assertEqual(machine.xmm[0], pack(1.5, 3.0),
                             module.__name__)
            # Second operand wins on NaN and on equal zeros.
            _, machine = run(module, "660f5dc1",
                             xmm={0: pack(math.nan, -0.0),
                                  1: pack(2.0, 0.0)})
            self.assertEqual(machine.xmm[0], pack(2.0, 0.0),
                             module.__name__)
            _, machine = run(module, "660f5fc1",
                             xmm={0: pack(math.nan, 0.0),
                                  1: pack(2.0, -0.0)})
            self.assertEqual(machine.xmm[0], pack(2.0, -0.0),
                             module.__name__)
            # Division by zero is IEEE, not a Python exception.
            _, machine = run(module, "660f5ec1",
                             xmm={0: pack(1.0, -1.0), 1: pack(0.0, 0.0)})
            self.assertEqual(machine.xmm[0], pack(math.inf, -math.inf),
                             module.__name__)
            _, machine = run(module, "660f5ec1",
                             xmm={0: pack(0.0, 1.0), 1: pack(0.0, -0.0)})
            low = struct.unpack("<d", struct.pack(
                "<Q", machine.xmm[0] & ((1 << 64) - 1)))[0]
            self.assertTrue(math.isnan(low), module.__name__)
            self.assertEqual(machine.xmm[0] >> 64, bits(-math.inf),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
