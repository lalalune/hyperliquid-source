import ast
import io
import json
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
HELPERS = ("_strict_json_unique_object", "_strict_json_reject_constant",
           "_strict_json_finite_float", "_strict_json_loads",
           "_strict_json_load")


def load_helpers():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in HELPERS]
    assert {n.name for n in nodes} == set(HELPERS), "helpers missing"
    ns = {"json": json}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<helpers>", "exec"), ns)
    return ns


NS = load_helpers()
strict = NS["_strict_json_loads"]


class StrictJsonLoadsTest(unittest.TestCase):
    def test_no_bare_site_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bare = strict_calls = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("load", "loads") \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "json":
                bare += 1
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id in ("_strict_json_load", "_strict_json_loads"):
                strict_calls += 1
        self.assertEqual(bare, 1)  # only inside the helper itself
        self.assertGreaterEqual(strict_calls, 2)

    def test_duplicate_key_refused(self):
        for text in ('{"a": 1, "a": 2}', '{"a": {"b": 1, "b": 2}}',
                     '[{"a": 1, "a": 1}]'):
            with self.assertRaises(json.JSONDecodeError):
                strict(text)
        # Defect shown: plain loads silently keeps the last value.
        self.assertEqual(json.loads('{"a": 1, "a": 2}'), {"a": 2})

    def test_non_finite_refused(self):
        for text in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}',
                     '{"a": 1e999}', '{"a": -1e999}'):
            with self.assertRaises(json.JSONDecodeError):
                strict(text)

    def test_normal_documents_unchanged_positive_control(self):
        docs = ['{"a": [1, 2.5, "x", true, null], "b": {}}',
                '[1, -0.0, 1e308, 1e-999, "\\u00e9"]',
                '{}', '[]', '"text"', '123', '-4.5e-3']
        for text in docs:
            self.assertEqual(strict(text), json.loads(text))
        self.assertEqual(strict(b'{"a": 1}'), {"a": 1})
        self.assertEqual(NS["_strict_json_load"](io.StringIO('{"a": 1}')),
                         {"a": 1})
        with self.assertRaises(json.JSONDecodeError):
            NS["_strict_json_load"](io.StringIO('{"a": NaN}'))


if __name__ == "__main__":
    unittest.main()
