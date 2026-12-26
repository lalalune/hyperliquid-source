"""Strict packet-integer tests for action-wire-variant-dispatch-crosswalk-115.

Python int(value) / int(value, base) string parsing silently accepts
underscores, surrounding whitespace, a "+" sign and non-ASCII unicode
digits, so a malformed packet integer field such as "1_000" or " 42 "
passes as the canonical value. These tests pin the hardened behaviour:
no bare variable-argument int() site (no base or literal base) remains
outside the strict_int helper, canonical strings per base still parse
identically (positive control), and non-canonical / float / bool input
is refused.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "action_wire_variant_dispatch_crosswalk_115.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "strict_int":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_int"]
    raise AssertionError("strict_int helper not found")


def bare_sites(tree):
    bad = []

    def is_literal_base(node):
        return isinstance(node, ast.Constant) \
            and isinstance(node.value, int) \
            and not isinstance(node.value, bool)

    def visit(node, in_helper):
        if isinstance(node, ast.FunctionDef) and node.name == "strict_int":
            in_helper = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "int" and not in_helper and node.args \
                and not isinstance(node.args[0], ast.Constant) \
                and not isinstance(node.args[0], ast.Starred):
            if len(node.args) == 1 and not node.keywords:
                bad.append(node.lineno)
            elif len(node.args) == 2 and not node.keywords \
                    and is_literal_base(node.args[1]):
                bad.append(node.lineno)
            elif len(node.args) == 1 and len(node.keywords) == 1 \
                    and node.keywords[0].arg == "base" \
                    and is_literal_base(node.keywords[0].value):
                bad.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, in_helper)

    visit(tree, False)
    return bad


class StrictIntTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_int = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_variable_int_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_canonical_strings_parse_identically(self):
        cases = [("0", None), ("42", None), ("-42", None), ("007", None),
                 ("12345678901234567890", None), ("ff", 16), ("FF", 16),
                 ("-ff", 16), ("0xff", 16), ("101", 2), ("0b101", 2),
                 ("17", 8), ("0o17", 8), ("z", 36), ("10", 10),
                 ("0x1F", 0), ("0o17", 0), ("0b101", 0), ("42", 0),
                 ("-0x10", 0), ("0", 0)]
        for text, base in cases:
            want = int(text) if base is None else int(text, base)
            got = self.strict_int(text) if base is None \
                else self.strict_int(text, base)
            self.assertEqual(got, want, (text, base))

    def test_int_passthrough(self):
        self.assertEqual(self.strict_int(42), 42)
        self.assertEqual(self.strict_int(-7), -7)
        with self.assertRaises(TypeError):
            self.strict_int(42, 16)

    def test_noncanonical_strings_refused(self):
        # int() accepts every one of these today.
        for text in ["1_000", " 42", "42 ", " 42 ", "+42", "\t42",
                     "\u0664\u0662", "\uff14\uff12"]:
            self.assertIsInstance(int(text), int)
            with self.assertRaises(ValueError):
                self.strict_int(text)
        for text, base in [("ff_ff", 16), (" ff", 16), ("+ff", 16),
                           ("0x1_0", 0), ("+0x10", 0), (" 0x10", 0)]:
            self.assertIsInstance(int(text, base), int)
            with self.assertRaises(ValueError):
                self.strict_int(text, base)

    def test_malformed_strings_refused(self):
        for text, base in [("", None), ("-", None), ("4 2", None),
                           ("42\n", None), ("0x", 0), ("0123", 0),
                           ("0xff", 10), ("8", 8), ("g", 16),
                           ("--42", None), ("0b2", 0)]:
            with self.assertRaises(ValueError):
                if base is None:
                    self.strict_int(text)
                else:
                    self.strict_int(text, base)

    def test_float_bool_and_other_types_refused(self):
        for value in [3.0, 3.9, -1.5, True, False, None, b"42",
                      bytearray(b"42"), [42], (42,), {"v": 42}]:
            with self.assertRaises(TypeError):
                self.strict_int(value)

    def test_invalid_base_refused(self):
        with self.assertRaises(ValueError):
            self.strict_int("10", 1)
        with self.assertRaises(ValueError):
            self.strict_int("10", 37)
        with self.assertRaises(TypeError):
            self.strict_int("10", "16")
        with self.assertRaises(TypeError):
            self.strict_int("10", True)


if __name__ == "__main__":
    unittest.main()
