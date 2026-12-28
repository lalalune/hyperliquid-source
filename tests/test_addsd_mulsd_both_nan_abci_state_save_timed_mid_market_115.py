#!/usr/bin/env python3
"""Both-NaN scalar double arithmetic in abci timed save + mid-market builder (#115).

The abci timed-save body 0x26a2c80 uses addsd (f2 0f 58 da at
0x26a2f75) and divsd (f2 0f 5e 0d cf5ddbfd at 0x26a2f79); the
mid-market builder body 0x58f4c70 uses addsd (f2 0f 58 c8 at
0x58f4d71), mulsd (f2 0f 59 c1 at 0x58f4d93) and subsd
(f2 0f 5c 05 8345b6fa at 0x58f4dd5). Scalar double arithmetic on raw
bits must follow the x86 NaN rules: the first NaN operand wins and is
quieted, and a freshly created NaN is the indefinite value
0xfff8000000000000. Both interpreters computed through Python floats,
so an addsd whose two operands are both NaN returned the second
operand instead of the first quieted, and the timed-save divsd
returned the positive canonical NaN for 0/0 and dropped a NaN
operand's payload on x/0.
"""
import struct
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import abci_state_save_timed_115 as abci  # noqa: E402
import mid_market_order_builder_115 as mid  # noqa: E402

SNAN = 0x7FF4000000000001
QNAN = 0xFFF8000000000002
FIRST_QUIETED = 0x7FFC000000000001
INDEFINITE = 0xFFF8000000000000
INF = 0x7FF0000000000000
ONE = 0x3FF0000000000000
TWO = 0x4000000000000000
UPPER = 0x1122334455667788
ENTRY = 0x100000
TWO_OP = {"addsd": 0x58, "mulsd": 0x59, "subsd": 0x5C, "divsd": 0x5E}


class _Image:
    def relative(self):
        return {}


def run_mid(op, left, right):
    machine = mid.Machine(_Image())
    machine.xmm[0] = left | UPPER << 64
    machine.xmm[1] = right
    machine.step(mid.Insn(ENTRY, 4, op, ("x", 0), ("x", 1), width=8))
    return machine.xmm[0]


def run_abci(op, left, right):
    machine = abci.Machine.__new__(abci.Machine)
    machine.xmm = [struct.pack("<QQ", left, UPPER),
                   struct.pack("<QQ", right, 0)] + [bytes(16)] * 14
    machine.pc = ENTRY
    machine.operand = lambda insn: ("r", 1)
    insn = types.SimpleNamespace(modrm=0, rep=0xF2, wide16=False,
                                 rex=0, va=ENTRY, size=4)
    assert machine.sse(insn, TWO_OP[op], bytes([0xC1]))
    return struct.unpack("<QQ", machine.xmm[0])


class BothNanScalarDouble(unittest.TestCase):
    def test_both_nan_first_operand_wins_quieted(self):
        for op in ("addsd", "subsd", "mulsd"):
            self.assertEqual(run_mid(op, SNAN, QNAN),
                             FIRST_QUIETED | UPPER << 64, op)
        for op in ("addsd", "subsd", "mulsd", "divsd"):
            self.assertEqual(run_abci(op, SNAN, QNAN),
                             (FIRST_QUIETED, UPPER), op)

    def test_single_nan_and_fresh_nan(self):
        for op in ("addsd", "subsd", "mulsd"):
            self.assertEqual(run_mid(op, ONE, SNAN) & ((1 << 64) - 1),
                             FIRST_QUIETED, op)
        for op in ("addsd", "subsd", "mulsd", "divsd"):
            self.assertEqual(run_abci(op, ONE, SNAN)[0],
                             FIRST_QUIETED, op)
        self.assertEqual(run_mid("addsd", INF, INF | (1 << 63))
                         & ((1 << 64) - 1), INDEFINITE)
        self.assertEqual(run_abci("addsd", INF, INF | (1 << 63))[0],
                         INDEFINITE)
        self.assertEqual(run_abci("divsd", 0, 0)[0], INDEFINITE)
        self.assertEqual(run_abci("divsd", SNAN, 0)[0], FIRST_QUIETED)

    def test_normal_arithmetic_unchanged(self):
        self.assertEqual(run_mid("addsd", ONE, ONE) & ((1 << 64) - 1), TWO)
        self.assertEqual(run_abci("addsd", ONE, ONE), (TWO, UPPER))
        self.assertEqual(run_mid("mulsd", TWO, TWO) & ((1 << 64) - 1),
                         0x4010000000000000)
        self.assertEqual(run_abci("divsd", TWO, ONE)[0], TWO)
        self.assertEqual(run_abci("divsd", ONE, 0)[0], INF)


if __name__ == "__main__":
    unittest.main()
