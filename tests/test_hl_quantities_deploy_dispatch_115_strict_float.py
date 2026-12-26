"""Strict packet-float tests for hl-quantities-deploy-dispatch-115.

Python float() string parsing silently accepts "nan"/"inf"/
"-infinity", underscores ("1_000.5"), surrounding whitespace, a "+"
sign and non-ASCII unicode digits, and "1e999" overflows to inf, so
malformed/non-finite packet float fields pass evidence checks they
should fail. These tests pin the hardened behaviour: no bare
variable-argument float() site remains outside the strict_float
helper, canonical decimal strings and finite int/float values parse
identically (positive control), and every lenient/non-finite form is
refused.
"""
import ast
import math
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "hl_quantities_deploy_dispatch_115.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "strict_float":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_float"]
    raise AssertionError("strict_float helper not found")


def bare_sites(tree):
    bad = []

    def visit(node, in_helper):
        if isinstance(node, ast.FunctionDef) and node.name == "strict_float":
            in_helper = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "float" and not in_helper \
                and len(node.args) == 1 and not node.keywords \
                and not isinstance(node.args[0], ast.Constant):
            bad.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, in_helper)

    visit(tree, False)
    return bad


class StrictFloatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_float = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_variable_float_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_canonical_values_parse_identically(self):
        for text in ["0", "-0", "1", "-1.5", ".5", "5.", "1e10",
                     "1E-10", "123456789.125", "-2.5e-3"]:
            self.assertEqual(self.strict_float(text), float(text))
        for value in [0, 3, -7, 2.5, -0.125]:
            self.assertEqual(self.strict_float(value), float(value))

    def test_lenient_strings_are_refused(self):
        # float() accepts every one of these today.
        for text in ["nan", "NaN", "inf", "-inf", "infinity",
                     "-infinity", "1_000.5", " 1.5", "1.5 ", "+1.5",
                     "\u0661.\u0665", "1e999", "-1e999"]:
            float(text)  # lenient parse succeeds pre-fix
            with self.assertRaises(ValueError):
                self.strict_float(text)

    def test_malformed_and_non_finite_are_refused(self):
        for value in ["", ".", "-", "1.2.3", "0x10", "1,5", "1e+10",
                      True, False, math.nan, math.inf, -math.inf,
                      None, b"1.5", [1.5]]:
            with self.assertRaises(ValueError):
                self.strict_float(value)


if __name__ == "__main__":
    unittest.main()
