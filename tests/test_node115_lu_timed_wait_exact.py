#!/usr/bin/env python3
"""Exact-int guard tests for site() in tools/node115_lu_timed_wait.py.

AST-extracts the nested site() so the node binary and packet files are
never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_timed_wait.py")
BODY_LO = 0x5BB2440


def load():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "site":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"BODY_LO": BODY_LO}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["site"]
    raise AssertionError("site() not found")


class ExactTest(unittest.TestCase):
    def test_exact_int_va(self):
        f = load()
        self.assertEqual(f(BODY_LO), 0)
        self.assertEqual(f(BODY_LO + 0x16), 0x16)
        for va in (True, float(BODY_LO), "va", None):
            with self.assertRaises(TypeError):
                f(va)
        for va in (0, BODY_LO - 1, -1):
            with self.assertRaises(ValueError):
                f(va)


if __name__ == "__main__":
    unittest.main()
