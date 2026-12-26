"""Mkdir parents tests for varint-size-state-115-freeze.

The tool creates its user-supplied output directory with a
bare mkdir(): a nested output path whose parent does not
exist yet raises FileNotFoundError before any work happens.
parents=True creates the chain; exist_ok stays False, so an
already-existing output directory still errors as before
(positive control).
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "varint_size_state_115_freeze.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and f.attr == "mkdir"):
            continue
        ok = any(k.arg == "parents"
                 and isinstance(k.value, ast.Constant)
                 and k.value.value is True
                 for k in node.keywords)
        if not ok:
            bad.append(node.lineno)
    return bad


class MkdirParentsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_mkdir_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_parents_creates_nested_and_keeps_exist_ok_false(self):
        with tempfile.TemporaryDirectory() as td:
            nested = Path(td) / "a" / "b" / "out"
            with self.assertRaises(FileNotFoundError):
                nested.mkdir()  # the pre-fix behaviour
            nested.mkdir(parents=True)
            self.assertTrue(nested.is_dir())
            with self.assertRaises(FileExistsError):
                nested.mkdir(parents=True)


if __name__ == "__main__":
    unittest.main()
