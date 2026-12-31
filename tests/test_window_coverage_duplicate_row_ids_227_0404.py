"""window-coverage-duplicate-row-ids: regression test (seri227)."""
import ast
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tests/window_coverage.py"


def load():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    ns = {"json": json, "sys": sys, "tempfile": tempfile, "Path": Path}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns["unqualified"]


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "research").mkdir()
        (self.root / "research/components.json").write_text(
            json.dumps({"components": []}))
        stub = types.ModuleType("byte_progress")
        stub.load_coverage = lambda root, path, components: {
            "windows": [{"id": "a", "relocation_qualified": True}]}
        self.saved = sys.modules.get("byte_progress")
        sys.modules["byte_progress"] = stub
        self.registry = {"evidence_sha256": {}}

    def tearDown(self):
        if self.saved is None:
            sys.modules.pop("byte_progress", None)
        else:
            sys.modules["byte_progress"] = self.saved
        self.tmp.cleanup()

    def test_well_formed_rows(self):
        self.assertEqual(load()(self.root, self.registry, [{"id": "a"}]), [])

    def test_duplicate_row_ids_rejected(self):
        # A set comparison collapses the duplicate, so one compared row
        # would silently answer for two requested rows.
        with self.assertRaises(AssertionError):
            load()(self.root, self.registry, [{"id": "a"}, {"id": "a"}])


if __name__ == "__main__":
    unittest.main()
