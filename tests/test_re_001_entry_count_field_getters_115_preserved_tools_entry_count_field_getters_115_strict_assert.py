"""Tests for the strict-assert consolidation in research/work-items/RE-001-entry-count-field-getters-115/preserved/tools/entry_count_field_getters_115.py.

Validation in this tool used assert statements, which Python strips
entirely under -O / PYTHONOPTIMIZE: a verification run could then
pass without checking anything. Every assert is now an explicit
if-not/raise AssertionError with the same condition and message.
The tool source is checked by AST so the test does not execute the
tool's module-level setup; behaviour controls use the same stdlib
construction.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-001-entry-count-field-getters-115/preserved/tools/entry_count_field_getters_115.py'


class StrictAssertTest(unittest.TestCase):
    def test_no_assert_statements_remain(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(asserts, [], "assert statements are stripped under -O")
        raises = [n for n in ast.walk(tree) if isinstance(n, ast.Raise)
                  and isinstance(n.exc, ast.Call) and isinstance(n.exc.func, ast.Name)
                  and n.exc.func.id == "AssertionError"]
        self.assertGreaterEqual(len(raises), 6)

    def test_positive_controls_explicit_raise(self):
        def check(cond, msg=""):
            if not (cond):
                raise AssertionError(msg)
        check(True, "ok")
        with self.assertRaises(AssertionError) as cm:
            check(False, "mismatch")
        self.assertEqual(str(cm.exception), "mismatch")
        # assert form is compiled away at optimize=2; explicit raise is not
        stripped = compile("assert False, 'x'", "<t>", "exec", optimize=2)
        exec(stripped, {})
        kept = compile("if not (False):\n    raise AssertionError('x')", "<t>", "exec", optimize=2)
        with self.assertRaises(AssertionError):
            exec(kept, {})


if __name__ == "__main__":
    unittest.main()
