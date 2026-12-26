#!/usr/bin/env python3
"""Regression tests for qword width in the spot-deploy spec helpers."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "spot_deploy_charge_115", os.path.join(ROOT, "tools", "spot_deploy_charge_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


U64 = (1 << 64) - 1


class NativeWidthTest(unittest.TestCase):
    def test_rate_x_is_a_qword(self):
        # x arrives in rsi: -1 spells U64 (past the split, returned
        # as-is) and 2**64 + 5 spells 5.
        self.assertEqual(mod.rate_spec(-1, 1.0), U64)
        self.assertEqual(mod.rate_spec((1 << 64) + 5, 1.0), 5)

    def test_rowget_fields_are_qwords(self):
        # length/base/idx are qwords: idx 2**64 spells row 0,
        # length -1 spells the huge qword length, idx -1 panics.
        self.assertEqual(mod.rowget_spec(3, 0x1000, 1 << 64), 0x1000)
        self.assertEqual(mod.rowget_spec(-1, 0x1000, 0), 0x1000)
        self.assertEqual(mod.rowget_spec(3, 0x1000, -1), "panic_row")

    def test_usdc_block_is_a_qword_pointer(self):
        self.assertEqual(mod.usdc_spec(1 << 64), "alloc_error")
        self.assertEqual(mod.usdc_spec(-16)[2], U64 - 15)

    def test_ceil_div100_fee_is_a_qword(self):
        self.assertEqual(mod.ceil_div100((1 << 64) + 99), 1)
        self.assertEqual(mod.ceil_div100(101), 2)


if __name__ == "__main__":
    unittest.main()
