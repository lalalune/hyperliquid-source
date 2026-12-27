"""Argparse positive-int tests for re007-json-identifier-reader-115.

Count-like options declared type=int accepted 0 and negative
values: range()/slice semantics then silently produced empty
or truncated evidence while still exiting successfully (or
crashed raw on modulo/division by zero). Every count option
now uses a _positive_int argparse type that rejects
non-positive values at parse time. Positive control:
ordinary positive values parse exactly as before.
"""
import argparse
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re007_json_identifier_reader_115.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute)
                and f.attr == "add_argument"):
            continue
        for k in node.keywords:
            if k.arg == "type" and isinstance(k.value, ast.Name) \
                    and k.value.id == "int":
                bad.append(node.lineno)
    return bad


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) \
                and node.name == "_positive_int":
            ns = {"argparse": argparse}
            exec(ast.get_source_segment(source, node), ns)
            return ns["_positive_int"]
    raise AssertionError("_positive_int helper not found")


class ArgparsePositiveIntTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.helper = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_type_int_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_positive_values_parse_unchanged(self):
        for text, expected in [("1", 1), ("3", 3),
                               ("5200", 5200)]:
            self.assertEqual(self.helper(text), expected)

    def test_non_positive_and_garbage_rejected(self):
        for text in ("0", "-1", "-5200", "abc", "1.5", ""):
            with self.assertRaises(
                    argparse.ArgumentTypeError, msg=text):
                self.helper(text)

    def test_argparse_reports_argument_error(self):
        parser = argparse.ArgumentParser()
        parser.add_argument("--cases", type=self.helper,
                            default=100)
        self.assertEqual(parser.parse_args([]).cases, 100)
        self.assertEqual(
            parser.parse_args(["--cases", "7"]).cases, 7)
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["--cases", "0"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
