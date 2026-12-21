#!/usr/bin/env python3
"""Exact-int guard tests for va_bytes() in tools/node115_lu_tail_route.py.

AST-extracts the nested va_bytes() with a synthetic buffer, so the node
binary and packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_tail_route.py")


def load():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "va_bytes":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"data": bytes([i % 256 for i in range(5120)]),
                  "text_off": 0x1000, "text_addr": 0x1000}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["va_bytes"]
    raise AssertionError("va_bytes() not found")


class ExactTest(unittest.TestCase):
    def test_exact_int_va_and_n(self):
        f = load()
        self.assertEqual(f(0x1000, 4), b"\x00\x01\x02\x03")
        self.assertEqual(f(0x1004, 2), b"\x04\x05")
        for args in ((True, 4), (0x1000, True), (4096.0, 4), (0x1000, 4.0),
                     ("4096", 4), (0x1000, None)):
            with self.assertRaises(TypeError):
                f(*args)
        for args in ((0, 4), (0xFFF, 4), (0x1000, -1)):
            with self.assertRaises(ValueError):
                f(*args)


if __name__ == "__main__":
    unittest.main()
