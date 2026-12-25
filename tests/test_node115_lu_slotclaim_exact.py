#!/usr/bin/env python3
"""Exact-int guard tests for read_at() in tools/node115_lu_slotclaim.py.

read_at() checks its image through the module's own helpers, so the whole
module is loaded; its verifier runs only under __main__, so the node binary
and packet files are never touched.
"""
import importlib.util
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_slotclaim.py")


def load():
    spec = importlib.util.spec_from_file_location("node115_lu_slotclaim", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.read_at

class ExactTest(unittest.TestCase):
    def test_exact_int_va_and_n(self):
        f = load()
        data = bytes(range(256)) * 20
        self.assertEqual(f(data, 0x1000, 4), data[0:4])
        for va, n in ((True, 4), (4096.0, 4), ("4096", 4), (None, 4),
                      (0x1000, True), (0x1000, 4.0), (0x1000, "4")):
            with self.assertRaises(TypeError):
                f(data, va, n)
        for va, n in ((0, 4), (0xFFF, 4), (-1, 4), (0x1000, -1)):
            with self.assertRaises(ValueError):
                f(data, va, n)

if __name__ == "__main__":
    unittest.main()
