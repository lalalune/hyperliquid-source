#!/usr/bin/env python3
"""Regression tests for manager op / guard byte native width."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "register_builtin_comparators115", os.path.join(ROOT, "tools", "register_builtin_comparators115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class NativeWidthTest(unittest.TestCase):
    def test_manager_op_read_at_edx_width(self):
        # op is the word in edx: 2**32 spells op 0, 2**32+1 op 1.
        self.assertEqual(
            mod.manager_dispatch("bytewise", None, 0xBEEF, 1 << 32),
            (mod.BLOCKS["bytewise"]["manager_slot"], 0))
        self.assertEqual(
            mod.manager_dispatch("reverse", None, 0xBEEF, (1 << 32) + 1),
            (0xBEEF, 0))
        self.assertEqual(
            mod.manager_dispatch("u64ts", None, 0xBEEF, (1 << 32) + 3),
            (None, 0))

    def test_unknown_family_is_value_error(self):
        with self.assertRaises(ValueError):
            mod.manager_dispatch("nope", None, None, 0)

    def test_guard_byte_0x100_is_clear_and_builds(self):
        cache = mod.NameCache()
        cache.guard = 0x100  # guard is one byte: 0x100 reads as 0
        self.assertEqual(cache.u64ts_name(),
                         b"leveldb.BytewiseComparator.u64ts")
        self.assertEqual(cache.builds, 1)

    def test_guard_byte_set_still_fast_path(self):
        cache = mod.NameCache(pre_built=True)
        cache.guard = 0x101
        self.assertEqual(cache.u64ts_name(),
                         b"leveldb.BytewiseComparator.u64ts")
        self.assertEqual(cache.acquires, 0)


if __name__ == "__main__":
    unittest.main()
