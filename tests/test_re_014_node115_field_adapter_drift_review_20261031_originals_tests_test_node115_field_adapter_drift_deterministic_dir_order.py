"""Tests for the deterministic-dir-order consolidation in research/work-items/RE-014-node115-field-adapter-drift-review-20261031/originals/tests/test_node115_field_adapter_drift.py.

Directory traversal (glob/rglob/iterdir/listdir) returns entries in
arbitrary OS order, so evidence built by iterating a directory can
differ run to run on identical input. The tool now wraps every such
traversal in sorted(). The tool source is checked by AST so the test
does not execute the tool's module-level setup; behaviour controls
use the same stdlib constructions on a temporary directory.
"""
import ast
import glob
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-014-node115-field-adapter-drift-review-20261031/originals/tests/test_node115_field_adapter_drift.py'


def traversal_calls(tree):
    bare = any(isinstance(n, ast.ImportFrom) and n.module == "os"
               and any(a.name == "listdir" for a in n.names) for n in ast.walk(tree))
    par = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            par[id(c)] = n
    calls = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        hit = False
        if isinstance(f, ast.Attribute):
            if f.attr in ("glob", "rglob", "iterdir"):
                hit = True
            elif f.attr == "listdir" and isinstance(f.value, ast.Name) and f.value.id == "os":
                hit = True
            elif f.attr in ("glob", "iglob") and isinstance(f.value, ast.Name) and f.value.id == "glob":
                hit = True
        elif isinstance(f, ast.Name) and f.id == "listdir" and bare:
            hit = True
        if hit:
            calls.append((n, par.get(id(n))))
    return calls


class DeterministicDirOrderTest(unittest.TestCase):
    def test_every_traversal_is_sorted(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = traversal_calls(tree)
        self.assertEqual(len(calls), 2)
        pinned = 0
        for node, parent in calls:
            self.assertIsInstance(parent, ast.Call, f"traversal at line {node.lineno} is not wrapped")
            self.assertIsInstance(parent.func, ast.Name)
            self.assertEqual(parent.func.id, "sorted", f"traversal at line {node.lineno} not sorted")
            pinned += 1
        self.assertGreaterEqual(pinned, 2)

    def test_positive_controls_sorted_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for name in ("b.txt", "a.txt", "c.txt"):
                (root / name).write_text(name, encoding="utf-8")
            expected = ["a.txt", "b.txt", "c.txt"]
            self.assertEqual(sorted(os.listdir(td)), expected)
            self.assertEqual([pathlib.Path(x).name for x in sorted(glob.glob(str(root / "*.txt")))], expected)
            self.assertEqual([x.name for x in sorted(root.iterdir())], expected)
            self.assertEqual([x.name for x in sorted(root.glob("*.txt"))], expected)
            # sorted order is a function of the names alone, repeatable
            self.assertEqual(sorted(os.listdir(td)), sorted(os.listdir(td)))


if __name__ == "__main__":
    unittest.main()
