#!/usr/bin/env python3
"""Exact-int guard tests for site() in tools/node115_lu_entry_word.py.

AST-extracts the nested site() from main() so the node binary and
packet files are never touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_entry_word.py")
HELPER_LO, HELPER_HI = 0x5BB6790, 0x5BB68D9


def load_site():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "site":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"HELPER_LO": HELPER_LO, "HELPER_HI": HELPER_HI}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["site"]
    raise AssertionError("site() not found")


class SiteExactTest(unittest.TestCase):
    def test_exact_int_va_in_helper_body(self):
        site = load_site()
        self.assertEqual(site(HELPER_LO), 0)
        self.assertEqual(site(HELPER_HI - 1), HELPER_HI - 1 - HELPER_LO)
        for bad in (True, False, HELPER_LO + 1.0, "x", None):
            with self.assertRaises(TypeError):
                site(bad)
        for bad in (0, HELPER_LO - 1, HELPER_HI, HELPER_HI + 1):
            with self.assertRaises(ValueError):
                site(bad)


if __name__ == "__main__":
    unittest.main()
