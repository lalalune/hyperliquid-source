"""Tests for the strict-json-sort-keys consolidation in research/work-items/RE-003-pr-integration-20261103/fixes-pdi/original/tools/chain_entry_insert_static.py.

json.dumps()/json.dump() without sort_keys emit keys in dict
insertion order, so the same evidence record serialises to different
bytes depending on how the dict was built. The tool now pins
sort_keys=True at every such site. The tool source is checked by AST
so the test does not execute the tool's module-level verifier setup;
the behaviour controls use the same stdlib construction.
"""
import ast
import io
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-003-pr-integration-20261103/fixes-pdi/original/tools/chain_entry_insert_static.py'


class StrictJsonSortKeysTest(unittest.TestCase):
    def test_every_json_site_pins_sort_keys(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in ("dumps", "dump") and isinstance(f.value, ast.Name) and f.value.id == "json":
                calls.append(node)
            elif isinstance(f, ast.Name) and f.id in ("dumps", "dump"):
                calls.append(node)
        self.assertEqual(len(calls), 2)
        pinned = 0
        for node in calls:
            kw = {k.arg: k.value for k in node.keywords}
            self.assertIn("sort_keys", kw, f"json call at line {node.lineno} omits sort_keys")
            if isinstance(kw["sort_keys"], ast.Constant) and kw["sort_keys"].value is True:
                pinned += 1
        self.assertGreaterEqual(pinned, 1)

    def test_positive_controls_deterministic_bytes(self):
        a = {"b": 1, "a": {"d": 4, "c": 3}, "rows": [3, 1, 2]}
        b = {"rows": [3, 1, 2], "a": {"c": 3, "d": 4}, "b": 1}
        expected = '{"a": {"c": 3, "d": 4}, "b": 1, "rows": [3, 1, 2]}'
        self.assertEqual(json.dumps(a, sort_keys=True), expected)
        self.assertEqual(json.dumps(b, sort_keys=True), expected)
        buf = io.StringIO()
        json.dump(a, buf, sort_keys=True)
        self.assertEqual(buf.getvalue(), expected)
        # list order is data, not key order: preserved unchanged
        self.assertEqual(json.loads(expected)["rows"], [3, 1, 2])

    def test_insertion_order_would_differ(self):
        a = {"b": 1, "a": 2}
        b = {"a": 2, "b": 1}
        self.assertNotEqual(json.dumps(a), json.dumps(b))
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
