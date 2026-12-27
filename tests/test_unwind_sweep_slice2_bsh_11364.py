"""Offline unit tests for RE-002-i11364-unwind-sweep-slice2-bsh (node #115)."""
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-slice2-bsh"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import unwind_registry as ur


def _load():
    spec = importlib.util.spec_from_file_location("unwind_sweep_slice2_bsh_verify", PKT / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestUnwindSweepSlice2Bsh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = uc.load_target()
        cls.mod = _load()
        cls.rows, cls.records = cls.mod.load()
        cls.known = cls.mod.others(cls.target)

    def test_manifest_intact(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-slice2-bsh/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harnesses.tsv', 'offline.log', 'records.jsonl', 'results.tsv', 'summary.json', 'verify.py'])
        for ln in (PKT / "MANIFEST.sha256").read_text().splitlines():
            if not ln.strip():
                continue
            h, rel = ln.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), h, rel)

    def test_rows_and_controls(self):
        self.assertGreater(len(self.rows), 50)
        self.mod.check(self.target, self.rows, self.records, self.known)
        self.mod.controls(self.target, self.rows, self.records, self.known)

    def test_auto_imported_into_registry(self):
        merged = ur.import_ledgers(self.target, ROOT)
        for r in self.rows:
            va = int(r["start"], 16)
            self.assertIn(va, merged)
            if r["result"] == "equal":
                self.assertEqual(merged[va]["result"], "equal")


if __name__ == "__main__":
    unittest.main()
