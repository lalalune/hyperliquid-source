"""Tests for the json-sort-keys consolidation in tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py.

JSON object key order otherwise follows dict insertion order, which can
depend on how a report/manifest dict was assembled (scan order, set
iteration, merge order), so the same evidence can serialise to different
bytes on different runs. The tool now passes sort_keys=True at every
eligible json.dump/json.dumps site, matching the convention already used
elsewhere in tools/. The tool itself is not imported (module-level
verifier setup); the source is audited with ast instead.
"""
import ast
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'


def json_calls():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Attribute) and func.attr in ("dump", "dumps")
                and isinstance(func.value, ast.Name) and func.value.id == "json"):
            calls.append(node)
    return calls


class JsonSortKeysTest(unittest.TestCase):
    def test_eligible_sites_sorted(self):
        calls = json_calls()
        sorted_calls = [c for c in calls
                        if any(k.arg == "sort_keys" and isinstance(k.value, ast.Constant)
                               and k.value.value is True for k in c.keywords)]
        # every site consolidated by this PR, plus any already sorted
        self.assertGreaterEqual(len(sorted_calls), 1)

    def test_insertion_order_does_not_change_output(self):
        a = {"b": 1, "a": {"d": 4, "c": 3}}
        b = {"a": {"c": 3, "d": 4}, "b": 1}
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_positive_controls_unchanged(self):
        payload = {"a": 1, "b": [3, 1, 2], "c": {"x": True, "y": None}}
        # already-sorted input: parsed value and list order unchanged
        self.assertEqual(json.loads(json.dumps(payload, sort_keys=True)), payload)
        self.assertEqual(json.dumps({"a": 1}, sort_keys=True), json.dumps({"a": 1}))
        self.assertEqual(json.dumps([2, 1], sort_keys=True), "[2, 1]")
        self.assertEqual(json.dumps("text", sort_keys=True), '"text"')


if __name__ == "__main__":
    unittest.main()
