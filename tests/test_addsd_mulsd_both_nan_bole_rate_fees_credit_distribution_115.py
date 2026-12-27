#!/usr/bin/env python3
"""Both-NaN scalar double arithmetic in bole-rate + fees-credit distribution (#115).

The bole rate_f64 body 0x36a0d80 uses addsd (f2 0f 58 c1 at 0x36a0f50)
and divsd (f2 0f 5e 05 1c84dbfc at 0x36a0f54); the fees-credit
distribution body 0x3c1ae50 uses addsd (f2 0f 58 d8 at 0x3c1b16a),
divsd (f2 0f 5e c6 at 0x3c1b209) and mulsd (f2 0f 59 cb at
0x3c1b217). Scalar double arithmetic on raw bits must follow the x86
NaN rules: the first NaN operand wins and is quieted, and a freshly
created NaN is the indefinite value 0xfff8000000000000. Both
interpreters computed through Python floats, so an addsd whose two
operands are both NaN returned the second operand instead of the
first quieted, and the distribution divsd returned the positive
canonical NaN for 0/0 and dropped a NaN operand's payload on x/0.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_rate115 as bole  # noqa: E402
import fees_credit_distribution_115 as fees  # noqa: E402

SNAN = 0x7FF4000000000001
QNAN = 0xFFF8000000000002
FIRST_QUIETED = 0x7FFC000000000001
INDEFINITE = 0xFFF8000000000000
INF = 0x7FF0000000000000
ONE = 0x3FF0000000000000
TWO = 0x4000000000000000
UPPER = 0x1122334455667788
ENTRY = 0x100000


class _Image:
    def relative(self):
        return {}


def run_bole(op, left, right):
    machine = bole.Machine(_Image())
    machine.xmm[0] = left | UPPER << 64
    machine.xmm[1] = right
    machine.step(bole.Insn(ENTRY, 4, op, ("x", 0), ("x", 1), width=8))
    return machine.xmm[0]


def run_fees(op, left, right):
    machine = fees.Machine(object(), {})
    machine.xmm[0] = [left, UPPER]
    machine.xmm[1] = [right, 0]
    machine.do_sse(fees.Insn(ENTRY, 4, op, (("x", 0), ("x", 1)), 64, b""))
    return machine.xmm[0]


class BothNanScalarDouble(unittest.TestCase):
    def test_both_nan_first_operand_wins_quieted(self):
        for op in ("addsd", "subsd", "mulsd", "divsd"):
            self.assertEqual(run_bole(op, SNAN, QNAN),
                             FIRST_QUIETED | UPPER << 64, op)
            self.assertEqual(run_fees(op, SNAN, QNAN),
                             [FIRST_QUIETED, UPPER], op)

    def test_single_nan_and_fresh_nan(self):
        for op in ("addsd", "subsd", "mulsd", "divsd"):
            self.assertEqual(run_bole(op, ONE, SNAN) & ((1 << 64) - 1),
                             FIRST_QUIETED, op)
            self.assertEqual(run_fees(op, ONE, SNAN)[0],
                             FIRST_QUIETED, op)
        self.assertEqual(run_bole("addsd", INF, INF | (1 << 63))
                         & ((1 << 64) - 1), INDEFINITE)
        self.assertEqual(run_fees("addsd", INF, INF | (1 << 63))[0],
                         INDEFINITE)
        self.assertEqual(run_bole("divsd", 0, 0) & ((1 << 64) - 1),
                         INDEFINITE)
        self.assertEqual(run_fees("divsd", 0, 0)[0], INDEFINITE)
        self.assertEqual(run_fees("divsd", SNAN, 0)[0], FIRST_QUIETED)

    def test_normal_arithmetic_unchanged(self):
        self.assertEqual(run_bole("addsd", ONE, ONE) & ((1 << 64) - 1), TWO)
        self.assertEqual(run_fees("addsd", ONE, ONE), [TWO, UPPER])
        self.assertEqual(run_bole("mulsd", TWO, TWO) & ((1 << 64) - 1),
                         0x4010000000000000)
        self.assertEqual(run_fees("divsd", TWO, ONE)[0], TWO)
        self.assertEqual(run_fees("divsd", ONE, 0)[0], INF)


if __name__ == "__main__":
    unittest.main()
