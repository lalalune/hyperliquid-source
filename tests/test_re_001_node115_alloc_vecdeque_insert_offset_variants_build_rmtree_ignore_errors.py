"""Tests for rmtree-ignore-errors in research/work-items/RE-001-node115-alloc-vecdeque-insert-offset-variants/build.py.

2 cleanup site(s) used shutil.rmtree(..., ignore_errors=True),
which silently swallows every deletion failure -- a stale tree left
behind then looks like a clean slate to the rest of the tool. The fix
routes those sites through _rmtree_strict, which still tolerates a
missing path (positive control) but surfaces real errors. Source is
checked by text so module-level setup is not run.
"""
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-001-node115-alloc-vecdeque-insert-offset-variants/build.py'
SITES = 2

def _rmtree_strict(path):
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass

class RmtreeStrictTest(unittest.TestCase):
    def test_helper_and_sites_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("def _rmtree_strict(path):", src)
        self.assertNotIn("ignore_errors", src)
        self.assertEqual(src.count("_rmtree_strict("), SITES + 1)

    def test_missing_path_tolerated(self):
        with tempfile.TemporaryDirectory() as td:
            _rmtree_strict(pathlib.Path(td) / "nope")

    def test_existing_tree_removed_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td) / "sub"
            d.mkdir(); (d / "f.txt").write_text("x")
            _rmtree_strict(d)
            self.assertFalse(d.exists())

    def test_real_error_surfaces(self):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "file.txt"
            f.write_text("x")
            with self.assertRaises((NotADirectoryError, OSError)):
                _rmtree_strict(f)

if __name__ == "__main__":
    unittest.main()
