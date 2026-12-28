"""Strict extremum tests for re010-action-type-matcher-115.

max(xs, key=f) / min(xs, key=f) silently return the FIRST item
attaining the extremal key, so tied evidence records are decided by
input order alone with no error. These tests pin the hardened
behaviour: no eligible bare max/min-with-key call remains outside
the strict_max/strict_min helpers, a unique extremum returns
exactly the builtin's item (positive control), a tied extremal key
is refused, and empty input still raises ValueError. The helpers
are extracted via AST so the tool module (possible top-level side
effects) is never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re010_action_type_matcher_115.py"


def load_helpers(tree, source):
    helpers = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in (
                "strict_max", "strict_min"):
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            helpers[node.name] = ns[node.name]
    if set(helpers) != {"strict_max", "strict_min"}:
        raise AssertionError("strict_max/strict_min helpers not found")
    return helpers


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id not in (
                "max", "min"):
            continue
        if len(node.args) != 1 or isinstance(node.args[0], ast.Starred):
            continue
        if len(node.keywords) != 1 or node.keywords[0].arg != "key":
            continue
        bad.append(node.lineno)
    return bad


class StrictExtremumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        helpers = load_helpers(cls.tree, cls.source)
        cls.strict_max = staticmethod(helpers["strict_max"])
        cls.strict_min = staticmethod(helpers["strict_min"])

    def test_no_bare_eligible_extremum_calls_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_unique_extremum_matches_builtin(self):
        records = [{"id": "a", "s": 2}, {"id": "b", "s": 7},
                   {"id": "c", "s": 4}]
        key = lambda r: r["s"]
        self.assertEqual(self.strict_max(records, key=key),
                         max(records, key=key))
        self.assertEqual(self.strict_min(records, key=key),
                         min(records, key=key))
        self.assertEqual(
            self.strict_max((r for r in records), key=key),
            {"id": "b", "s": 7})
        self.assertEqual(self.strict_min(["bb", "a", "ccc"], key=len),
                         "a")

    def test_tied_extremal_key_is_refused(self):
        records = [{"id": "a", "s": 7}, {"id": "b", "s": 7},
                   {"id": "c", "s": 1}]
        key = lambda r: r["s"]
        # The builtin silently keeps whichever tied record came first:
        self.assertEqual(max(records, key=key), {"id": "a", "s": 7})
        self.assertEqual(max(reversed(records), key=key),
                         {"id": "b", "s": 7})
        with self.assertRaises(ValueError):
            self.strict_max(records, key=key)
        low = [{"id": "a", "s": 1}, {"id": "b", "s": 1},
               {"id": "c", "s": 9}]
        with self.assertRaises(ValueError):
            self.strict_min(low, key=key)
        # A tie below the extremum does not block a unique winner:
        self.assertEqual(self.strict_max(low, key=key),
                         {"id": "c", "s": 9})

    def test_empty_input_still_raises_value_error(self):
        with self.assertRaises(ValueError):
            self.strict_max([], key=lambda r: r["s"])
        with self.assertRaises(ValueError):
            self.strict_min(iter([]), key=len)


if __name__ == "__main__":
    unittest.main()
