#!/usr/bin/env python3
"""Regression tests for Status field widths and message copy."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "stats_snapshot_insert_115", os.path.join(ROOT, "tools", "stats_snapshot_insert_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class StatusWidthTest(unittest.TestCase):
    def test_code_u16_subcode_u32_not_bytes(self):
        # Layout pinned in the module docstring: code u16 at +0x00,
        # subcode u32 at +0x02, message pointer at +0x08.
        s = mod.Status(0x104, 0x12345678, "msg")
        self.assertEqual(s.code, 0x104)
        self.assertEqual(s.subcode, 0x12345678)

    def test_ok_tests_low_code_byte(self):
        self.assertTrue(mod.Status(0x100).ok())
        self.assertFalse(mod.Status(0x104).ok())
        self.assertTrue(mod.Status(0).ok())

    def test_copy_truncates_message_at_nul(self):
        # The copy goes through the strlen-sized strdup helper.
        self.assertEqual(mod.Status(4, 0, "hi\0bye").copy().message, "hi")
        self.assertEqual(mod.Status(4, 0, "hi").copy().message, "hi")


if __name__ == "__main__":
    unittest.main()
