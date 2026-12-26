#!/usr/bin/env python3
"""Regression tests for the factory copy's cache shared_ptr."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "table_factory_role9_115", os.path.join(ROOT, "tools", "table_factory_role9_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def factory(role_value):
    src = mod.BlockBasedTableFactory()
    src.role_map = mod.RoleMap({9: role_value})
    control = mod.ControlBlock(0x1234)
    src.cache_shared = mod.SharedPtr("cache", control)
    return src, control


class CopyFactoryCacheTest(unittest.TestCase):
    def test_copy_addrefs_cache_and_is_independent(self):
        src, control = factory(1)  # role-9 value 1: no holder build
        dst = mod.copy_factory(src)
        self.assertIsNot(dst.cache_shared, src.cache_shared)
        self.assertEqual(control.use, 2)
        dst.cache_shared.release()
        self.assertEqual(control.use, 1)
        self.assertEqual(src.cache_shared.ptr, "cache")
        self.assertFalse(control.destroyed)

    def test_holder_build_path_also_copies(self):
        src, control = factory(0)  # holder build copies it again
        dst = mod.copy_factory(src)
        self.assertIsNotNone(dst.holder)
        # src + dst + impl's copy of the factory +0x58 shared_ptr
        self.assertEqual(control.use, 3)
        self.assertIsNot(dst.cache_shared, src.cache_shared)

    def test_missing_role9_throws_without_addref(self):
        src, control = factory(1)
        src.role_map = mod.RoleMap({8: 0})
        with self.assertRaises(mod.OutOfRangeError):
            mod.copy_factory(src)
        self.assertEqual(control.use, 1)


if __name__ == "__main__":
    unittest.main()
