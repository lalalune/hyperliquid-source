"""Tests for the override-aliasing fix in tools/switch_memtable115.py.

_apply_overrides(db, overrides) used to install override lists and dicts
into db by reference. The switch model appends to and pops from db lists
during a run, so those mutations leaked back into the caller's recorded
inputs and a replay appended/popped a second time. Overrides are now
deep-copied on the way in.

The helper is loaded by AST extraction so the test does not import the
whole tool module (which needs the node #115 ELF parsers).
"""
import ast
import copy
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/switch_memtable115.py"


def load_apply_overrides():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_apply_overrides":
            namespace = {"copy": copy}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_apply_overrides"]
    raise AssertionError("_apply_overrides not found in " + str(TOOL))


def sample_overrides():
    return {
        "column_families": [{"id": 1, "name": "default"}],
        "mutable": {"max_background_jobs": 2},
        "other": [1, 2, 3],
    }


class ApplyOverridesAliasTest(unittest.TestCase):
    def test_mutating_db_leaves_overrides_unchanged(self):
        apply_overrides = load_apply_overrides()
        overrides = sample_overrides()
        db = {"mutable": {}}
        apply_overrides(db, overrides)
        # Simulate what the switch run does to db lists/dicts.
        db["column_families"].append({"id": 2, "name": "extra"})
        db["column_families"][0]["id"] = 99
        db["mutable"]["max_background_jobs"] = 7
        db["other"].append(4)
        self.assertEqual(overrides, sample_overrides())

    def test_db_gets_fresh_objects_not_aliases(self):
        apply_overrides = load_apply_overrides()
        overrides = sample_overrides()
        db = {"mutable": {}}
        apply_overrides(db, overrides)
        self.assertIsNot(db["column_families"], overrides["column_families"])
        self.assertIsNot(db["column_families"][0], overrides["column_families"][0])
        self.assertIsNot(db["other"], overrides["other"])
        self.assertEqual(db["column_families"], overrides["column_families"])
        self.assertEqual(db["other"], overrides["other"])

    def test_values_preserved_after_apply(self):
        apply_overrides = load_apply_overrides()
        overrides = sample_overrides()
        db = {"mutable": {}}
        result = apply_overrides(db, overrides)
        self.assertIs(result, db)
        self.assertEqual(db["column_families"], [{"id": 1, "name": "default"}])
        self.assertEqual(db["mutable"], {"max_background_jobs": 2})
        self.assertEqual(db["other"], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
