"""Unlink missing-ok tests for re11-storage-account-extcodecopy115.

Cleanup unlink() without missing_ok raises FileNotFoundError
when the file is already gone; in a finally block that masks
the real result or exception the cleanup was protecting.
Every cleanup unlink in the tool is idempotent
(missing_ok=True). Positive control: an existing file is
still removed, and removing it again is a no-op.
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re11_storage_account_extcodecopy115.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and f.attr == "unlink"):
            continue
        if isinstance(f.value, ast.Name) and f.value.id == "os":
            bad.append((node.lineno, "os.unlink"))
            continue
        ok = any(k.arg == "missing_ok"
                 and isinstance(k.value, ast.Constant)
                 and k.value.value is True
                 for k in node.keywords)
        if not ok:
            bad.append((node.lineno, "unlink"))
    return bad


class UnlinkMissingOkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_unlink_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_missing_ok_removes_existing_and_tolerates_absent(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "temp.bin"
            p.write_bytes(b"x")
            p.unlink(missing_ok=True)
            self.assertFalse(p.exists())
            p.unlink(missing_ok=True)  # already gone: no-op
            with self.assertRaises(FileNotFoundError):
                p.unlink()  # the pre-fix behaviour


if __name__ == "__main__":
    unittest.main()
