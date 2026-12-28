#!/usr/bin/env python3
"""Both-NaN scalar double arithmetic in risk-position-ratio / twap-slice (#115).

Scalar double instructions occur in the named bodies of both tools
(risk_position_ratio115 body 0x446b840: f2 0f 58 d0 addsd xmm2,xmm0 at
0x446bb00, f2 0f 59 d0 mulsd xmm2,xmm0 at 0x446bbf1;
twap_slice_115 body 0x5a305e0: f2 0f 58 c8 addsd xmm1,xmm0 at
0x5a30ae9, f2 0f 59 c1 mulsd xmm0,xmm1 at 0x5a30b06).
x86 scalar double add/sub/mul/div return the first NaN operand,
quieted, when either operand is NaN, and the indefinite QNaN
0xfff8000000000000 for a freshly created NaN.  Both interpreters
computed through Python floats, which return the second NaN operand
when both operands are NaN and a positive canonical NaN for 0/0.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import risk_position_ratio115 as risk  # noqa: E402
import twap_slice_115 as twap  # noqa: E402

MODULES = (risk, twap)
FIRST_SNAN = 0x7FF0000000000001
FIRST_QUIETED = 0x7FF8000000000001
SECOND_NAN = 0xFFF8000000000002
INDEFINITE = 0xFFF8000000000000
OPS = {"addsd": "f20f58c1", "subsd": "f20f5cc1",
       "mulsd": "f20f59c1", "divsd": "f20f5ec1"}


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(mod, op, left, right):
    machine = mod.Machine(None)
    machine.xmm[0] = (0xDEADBEEF << 64) | left
    machine.xmm[1] = right
    code = bytes.fromhex(OPS[op])
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine.xmm[0]


class BothNanScalarDouble(unittest.TestCase):
    def test_both_nan_first_operand_quieted(self):
        for mod in MODULES:
            for op in OPS:
                result = run(mod, op, FIRST_SNAN, SECOND_NAN)
                self.assertEqual(result & ((1 << 64) - 1), FIRST_QUIETED,
                                 "%s %s" % (mod.__name__, op))
                self.assertEqual(result >> 64, 0xDEADBEEF,
                                 "%s %s upper lane" % (mod.__name__, op))

    def test_single_nan_and_fresh_indefinite(self):
        for mod in MODULES:
            self.assertEqual(run(mod, "addsd", bits(1.0), SECOND_NAN)
                             & ((1 << 64) - 1), SECOND_NAN, mod.__name__)
            self.assertEqual(run(mod, "divsd", bits(0.0), bits(0.0))
                             & ((1 << 64) - 1), INDEFINITE, mod.__name__)
            self.assertEqual(run(mod, "mulsd", bits(0.0),
                                 bits(float("inf"))) & ((1 << 64) - 1),
                             INDEFINITE, mod.__name__)

    def test_normal_arithmetic_unchanged(self):
        for mod in MODULES:
            self.assertEqual(run(mod, "addsd", bits(1.5), bits(2.25))
                             & ((1 << 64) - 1), bits(3.75), mod.__name__)
            self.assertEqual(run(mod, "mulsd", bits(1.5), bits(2.0))
                             & ((1 << 64) - 1), bits(3.0), mod.__name__)
            self.assertEqual(run(mod, "divsd", bits(1.0), bits(0.0))
                             & ((1 << 64) - 1), bits(float("inf")),
                             mod.__name__)


if __name__ == "__main__":
    unittest.main()
