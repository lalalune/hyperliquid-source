#!/usr/bin/env python3
"""Regression tests for tools/statisticsimpl_vtable_115.py shard_bits width and reset capacity."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
_spec = importlib.util.spec_from_file_location(
    "statisticsimpl_vtable_115", os.path.join(ROOT, "tools", "statisticsimpl_vtable_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)



class ShardBitsWidth(unittest.TestCase):
    def test_shard_bits_read_as_u8(self):
        # -253 & 0xFF == 3, the same +0x68 byte as 259 & 0xFF.
        impl = mod.StatisticsImpl(shard_bits=-253)
        self.assertEqual(impl.shard_bits, 3)
        self.assertEqual(len(impl.shards), 8)


class ResetCapacity(unittest.TestCase):
    def test_reset_clears_extra_physical_slots(self):
        impl = mod.StatisticsImpl(shard_bits=0)
        impl.record_histogram(52, 100, cpu=(1, 0))
        impl.set_ticker(178, 7)
        self.assertEqual(impl.get_histogram_data(52)["count"], 1)
        self.assertEqual(impl.get_ticker_count(178), 7)
        impl.reset()
        self.assertEqual(impl.get_histogram_data(52)["count"], 0)
        self.assertEqual(impl.get_ticker_count(178), 0)

    def test_reset_still_clears_valid_ids(self):
        impl = mod.StatisticsImpl(shard_bits=0)
        impl.record_tick(3, 5, cpu=(1, 0))
        impl.record_histogram(4, 100, cpu=(1, 0))
        impl.reset()
        self.assertEqual(impl.get_ticker_count(3), 0)
        self.assertEqual(impl.get_histogram_data(4)["count"], 0)


if __name__ == "__main__":
    unittest.main()
