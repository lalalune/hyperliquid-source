"""replaced-rows-record-pointer-negative-index: regression test (seri227)."""
import ast
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tests/replaced_rows.py"


def load(ns):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body
             if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
    for n in nodes:
        if hasattr(n, "decorator_list"):
            n.decorator_list = []
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        data = json.dumps({"records": [{"id": "first"}, {"id": "last"}]}).encode()
        (self.root / "records.json").write_bytes(data)
        registry = {"evidence_sha256": {
            "records.json": hashlib.sha256(data).hexdigest()}}
        ns = load({"Path": Path, "hashlib": hashlib, "json": json, "sys": sys,
                   "SAME": (), "NODE": "node", "SHA256": "x"})
        self.rows = ns["ReplacedRows"](self.root, registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_well_formed_pointer(self):
        ref = {"path": "records.json", "pointer": ["records", 0]}
        self.assertEqual(self.rows.record(ref)["id"], "first")

    def test_negative_and_bool_pointer_rejected(self):
        for key in (-1, True, 1.0):
            ref = {"path": "records.json", "pointer": ["records", key]}
            with self.assertRaises(AssertionError):
                self.rows.record(ref)


if __name__ == "__main__":
    unittest.main()
