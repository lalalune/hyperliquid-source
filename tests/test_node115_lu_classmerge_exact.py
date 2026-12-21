#!/usr/bin/env python3
"""Exact-int guard tests for off() in tools/node115_lu_classmerge.py.

AST-extracts the nested off() from main() so the node binary and
packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_classmerge.py")


def load_off():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "off":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["off"]
    raise AssertionError("off() not found")


class OffExactTest(unittest.TestCase):
    def test_exact_int_va(self):
        off = load_off()
        self.assertEqual(off(0x1000), 0)
        self.assertEqual(off(0x63B9690), 0x63B9690 - 0x1000)
        for bad in (True, False, 4096.0, "4096", None):
            with self.assertRaises(TypeError):
                off(bad)
        for bad in (0, 1, 0xFFF, -1):
            with self.assertRaises(ValueError):
                off(bad)


if __name__ == "__main__":
    unittest.main()
