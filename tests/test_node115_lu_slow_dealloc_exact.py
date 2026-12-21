#!/usr/bin/env python3
"""Exact-int guard tests for text_bytes() in tools/node115_lu_slow_dealloc.py.

AST-extracts text_bytes() so the node binary and packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_slow_dealloc.py")


def load():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "text_bytes":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["text_bytes"]
    raise AssertionError("text_bytes() not found")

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
