#!/usr/bin/env python3
"""Exact-int guard tests for at() in tools/node115_lu_timeout_handler.py.

AST-extracts at() so the node binary and packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_timeout_handler.py")


def load():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "at":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"data": bytes(range(256)) * 8}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["at"]
    raise AssertionError("at() not found")


class ExactTest(unittest.TestCase):
    def test_exact_int_va_and_n(self):
        f = load()
        self.assertEqual(f(0x1000, 4), bytes([0, 1, 2, 3]))
        self.assertEqual(f(0x1000, 0), b"")
        for va, n in ((True, 4), (float(0x1000), 4), ("va", 4), (0x1000, True), (0x1000, 1.0)):
            with self.assertRaises(TypeError):
                f(va, n)
        for va, n in ((0, 4), (0xFFF, 4), (0x1000, -1)):
            with self.assertRaises(ValueError):
                f(va, n)


if __name__ == "__main__":
    unittest.main()
