#!/usr/bin/env python3
"""Exact-int guard tests for text_off() in tools/node115_lu_sizerep.py.

AST-extracts text_off() so the node binary and packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_sizerep.py")


def load():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "text_off":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["text_off"]
    raise AssertionError("text_off() not found")

class ExactTest(unittest.TestCase):
    def test_exact_int_va(self):
        f = load()
        self.assertEqual(f(0x1000), 0)
        self.assertEqual(f(0x63B827F), 0x63B827F - 0x1000)
        for bad in (True, False, 4096.0, "4096", None):
            with self.assertRaises(TypeError):
                f(bad)
        for bad in (0, 1, 0xFFF, -1):
            with self.assertRaises(ValueError):
                f(bad)

if __name__ == "__main__":
    unittest.main()
