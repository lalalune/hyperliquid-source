"""Tempdir-cleanup tests for builder-wrapper-identities-static.

TemporaryDirectory without ignore_cleanup_errors raises on
exit when cleanup fails (temp tree replaced, locked, or
permission-denied), masking the real result or the original
exception. Every TemporaryDirectory in the tool ignores
cleanup errors. Positive control: normal cleanup still
removes the directory and its contents.
"""
import ast
import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "builder_wrapper_identities_static.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else (
            f.id if isinstance(f, ast.Name) else None)
        if name != "TemporaryDirectory":
            continue
        ok = any(k.arg == "ignore_cleanup_errors"
                 and isinstance(k.value, ast.Constant)
                 and k.value.value is True
                 for k in node.keywords)
        if not ok:
            bad.append(node.lineno)
    return bad


class TempdirCleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_temporary_directory_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_cleanup_error_does_not_mask_result(self):
        # Simulate a cleanup failure: the temp path has been
        # replaced by a regular file before cleanup runs.
        for ignore in (False, True):
            obj = tempfile.TemporaryDirectory(
                ignore_cleanup_errors=ignore)
            moved = obj.name + "-moved"
            os.rename(obj.name, moved)
            Path(obj.name).write_text("x", encoding="utf-8")
            try:
                if ignore:
                    obj.cleanup()  # must not raise
                else:
                    with self.assertRaises(OSError):
                        obj.cleanup()  # pre-fix behaviour
            finally:
                Path(obj.name).unlink(missing_ok=True)
                shutil.rmtree(moved, ignore_errors=True)

    def test_normal_cleanup_still_removes_directory(self):
        with tempfile.TemporaryDirectory(
                ignore_cleanup_errors=True) as td:
            Path(td, "snapshot.bin").write_bytes(b"data")
            name = td
        self.assertFalse(Path(name).exists())


if __name__ == "__main__":
    unittest.main()
