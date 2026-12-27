"""Exists-guard tests for re009-indexed-artifact-content-115.

Path.exists() follows symlinks and accepts any file type:
a dangling symlink reports exists() == False (bypassing
"must be new" output guards, then mkdir raises a raw
FileExistsError), and a directory reports exists() == True
(passing a read guard, then read_text/read_bytes raises
IsADirectoryError). The tool pairs exists() with
is_symlink() for newness/destination guards and uses
is_file() for read guards. Positive controls: regular
files and symlink-to-file reads behave as before, and a
symlink-to-directory destination is still accepted where
it was before.
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re009_indexed_artifact_content_115.py"


def unguarded_exists(tree):
    """exists() calls not paired with is_symlink() in the
    same boolean expression."""
    paired = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.BoolOp):
            attrs = [n.func.attr for n in ast.walk(node)
                     if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute)]
            if "is_symlink" in attrs:
                for n in ast.walk(node):
                    if isinstance(n, ast.Call) \
                            and isinstance(n.func, ast.Attribute) \
                            and n.func.attr == "exists":
                        paired.add(id(n))
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) \
                and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "exists" \
                and id(node) not in paired:
            bad.append(node.lineno)
    return bad


class ExistsGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_unguarded_exists_remain(self):
        self.assertEqual(unguarded_exists(self.tree), [])

    def test_guard_semantics(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            dangling = d / "out"
            dangling.symlink_to(d / "nope")
            # pre-fix newness guard is bypassed:
            self.assertFalse(dangling.exists())
            # hardened guard catches it:
            self.assertTrue(dangling.exists()
                            or dangling.is_symlink())
            with self.assertRaises(FileExistsError):
                dangling.mkdir(parents=True)
            real_dir = d / "real"
            real_dir.mkdir()
            # pre-fix read guard passes a directory:
            self.assertTrue(real_dir.exists())
            self.assertFalse(real_dir.is_file())
            with self.assertRaises(IsADirectoryError):
                real_dir.read_bytes()
            f = d / "f.txt"
            f.write_text("x", encoding="utf-8")
            self.assertTrue(f.is_file())
            link = d / "link.txt"
            link.symlink_to(f)
            self.assertTrue(link.is_file())  # read unchanged
            dir_link = d / "dirlink"
            dir_link.symlink_to(real_dir)
            self.assertTrue(dir_link.is_dir())  # dest unchanged


if __name__ == "__main__":
    unittest.main()
