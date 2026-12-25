#!/usr/bin/env python3
"""Shift/rotate flag regressions for order_host_checks + order_gate_checks (#115).

x86-64: the shift count is masked (31 below 64-bit, 63 at 64-bit) and a
masked count of 0 leaves flags untouched. For a masked count of 1, OF is
defined: shl OF = MSB(result) xor CF, shr OF = MSB(original), sar OF = 0,
rol OF = MSB(result) xor CF. A byte/word rol whose masked count exceeds
the operand width still rotates (count taken modulo the width for the
result, CF = LSB of the result).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_gate_checks_115 as gate  # noqa: E402
import order_host_checks_115 as host  # noqa: E402


def machine(module):
    m = module.Machine.__new__(module.Machine)
    m.flags = [False, False, False, False, False]
    m.pc = 0
    return m


class RolWidthTest(unittest.TestCase):
    def test_byte_rol_count_past_width(self):
        m = machine(host)
        # rol al, 9 with al=0x81: masked count 9, effective rotate 1.
        self.assertEqual(m.shift(0, 0x81, 9, 8), 0x03)
        self.assertEqual(m.flags[0], True)   # CF = LSB of result
        self.assertIsNone(m.flags[3])        # OF undefined for count != 1

    def test_word_rol_count_past_width(self):
        m = machine(host)
        self.assertEqual(m.shift(0, 0x8001, 17, 16), 0x0003)
        self.assertEqual(m.flags[0], True)

    def test_rol_count_one_sets_of(self):
        m = machine(host)
        self.assertEqual(m.shift(0, 0x40000000, 1, 32), 0x80000000)
        self.assertEqual(m.flags[:4], [False, False, False, True])


class ShiftOfTest(unittest.TestCase):
    def test_host_shl_count_one_of(self):
        m = machine(host)
        self.assertEqual(m.shift(4, 0x40000000, 1, 32), 0x80000000)
        self.assertEqual(m.flags[3], True)
        self.assertEqual(m.condition(0), True)    # jo taken
        self.assertEqual(m.condition(12), False)  # jl: SF == OF here
        self.assertEqual(m.condition(13), True)   # jge: SF == OF

    def test_gate_shr_count_one_of(self):
        m = machine(gate)
        self.assertEqual(m.shift(5, 0x80000000, 1, 32), 0x40000000)
        self.assertEqual(m.flags[3], True)        # OF = original MSB

    def test_gate_sar_count_one_of_clear(self):
        m = machine(gate)
        m.flags = [False, False, False, True, False]
        self.assertEqual(m.shift(7, 0x80000000, 1, 32), 0xC0000000)
        self.assertEqual(m.flags[3], False)

    def test_gate_masked_count_one_of(self):
        m = machine(gate)
        # imm8 33 at 32-bit width masks to 1, so OF is defined again.
        self.assertEqual(m.shift(4, 0x40000000, 33, 32), 0x80000000)
        self.assertEqual(m.flags[3], True)

    def test_count_zero_and_undefined_of_preserved(self):
        m = machine(gate)
        m.flags = [True, True, True, True, False]
        self.assertEqual(m.shift(4, 0x40000000, 32, 32), 0x40000000)
        self.assertEqual(m.flags[:4], [True, True, True, True])
        m.shift(4, 0x40000000, 2, 32)
        self.assertIsNone(m.flags[3])             # OF undefined, count > 1


if __name__ == "__main__":
    unittest.main()
