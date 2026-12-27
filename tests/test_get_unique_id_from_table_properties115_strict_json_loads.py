"""Strict JSON loading tests for get-unique-id-from-table-properties115.

Plain json.loads silently keeps the last value for a duplicate
object key and accepts the non-standard NaN/Infinity constants
plus literals that overflow to inf (1e999), so corrupted or
hand-edited evidence could pass a check its bytes should fail.
The tool now loads through _strict_json_loads (or the same
hooks on partially-strict sites), matching the strict pattern
already used elsewhere in this repo. These tests extract the
actual helpers from the tool; the positive control shows
normal documents parse identically to plain json.loads.
"""
import ast
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "get_unique_id_from_table_properties115.py"
HELPERS = ("_strict_json_unique_object",
           "_strict_json_reject_constant",
           "_strict_json_finite_float",
           "_strict_json_loads")


def load_helpers():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in HELPERS]
    assert {n.name for n in nodes} == set(HELPERS), \
        "strict-json helpers missing from tool"
    ns = {"json": json}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "<helpers>", "exec"), ns)
    return ns


NS = load_helpers()
strict = NS["_strict_json_loads"]


class StrictJsonLoadsTests(unittest.TestCase):
    def test_duplicate_key_refused_top_and_nested(self):
        for text in ('{"a": 1, "a": 2}',
                     '{"a": {"b": 1, "b": 2}}',
                     '[{"a": 1, "a": 1}]'):
            with self.assertRaises(json.JSONDecodeError):
                strict(text)

    def test_non_finite_constants_refused(self):
        for text in ('{"a": NaN}', '{"a": Infinity}',
                      '{"a": -Infinity}', "NaN"):
            with self.assertRaises(json.JSONDecodeError):
                strict(text)

    def test_overflowing_float_literal_refused(self):
        for text in ('{"a": 1e999}', '{"a": -1e999}'):
            with self.assertRaises(json.JSONDecodeError):
                strict(text)

    def test_plain_loads_accepts_them_defect_shown(self):
        self.assertEqual(json.loads('{"a": 1, "a": 2}'),
                         {"a": 2})
        self.assertNotEqual(json.loads('{"a": NaN}')["a"],
                            json.loads('{"a": NaN}')["a"])

    def test_normal_documents_unchanged_positive_control(self):
        docs = ['{"a": [1, 2.5, "x", true, null], "b": {}}',
                '[1, -0.0, 1e308, 1e-999, "\\u00e9"]',
                '{}', "[]", '"text"', "123", "-4.5e-3"]
        for text in docs:
            self.assertEqual(strict(text), json.loads(text))
        self.assertEqual(strict(b'{"a": 1}'), {"a": 1})

    def test_invalid_json_still_decode_error(self):
        with self.assertRaises(json.JSONDecodeError):
            strict("{not json")

    def test_no_bare_loads_site_remains_in_tool(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "json"
                    and node.func.attr == "loads"):
                continue
            arg = node.args[0] if node.args else None
            if isinstance(arg, ast.Call) and \
                    isinstance(arg.func, ast.Attribute) and \
                    arg.func.attr == "dumps":
                continue  # own-dumps round-trip
            present = {k.arg for k in node.keywords}
            self.assertTrue(
                {"object_pairs_hook", "parse_constant",
                  "parse_float"} <= present,
                f"non-strict json.loads at line {node.lineno}")


if __name__ == "__main__":
    unittest.main()
