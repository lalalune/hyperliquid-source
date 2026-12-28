"""RE-002-node115-library-residual-dispositions: the ledger agrees with node #115 and rejects changed rows."""
import hashlib
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-node115-library-residual-dispositions"


class LibraryResidualDispositions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("library_residual_verify", PACKET / "verify.py")
        cls.verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.verify)

    def test_ledger(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(p.stdout, (PACKET / "offline.log").read_text())

    def test_changed_rows_are_rejected(self):
        rows = self.verify.table(PACKET / "dispositions.tsv")
        first = next(r for r in rows if r["role"] == "first-party")
        slotless = next(r for r, f in zip(rows, self.verify.table(PACKET / "facts.tsv")) if f["data_slots"] == "-")
        changes = [("dependency", first, "rust-core"), ("owner", first, "nowhere"), ("open_because", first, ""),
                   ("basis", slotless, "slot"), ("start", first, hex(int(first["start"], 16) + 1))]
        for column, row, value in changes:
            self.assertTrue(self.verify.problems([dict(r, **{column: value}) if r is row else r for r in rows]), column)
        self.assertTrue(self.verify.problems(rows[1:]))
        self.assertFalse(self.verify.problems(rows))

    def test_holdout_counts(self):
        rows = self.verify.table(PACKET / "holdout.tsv")
        kind = sum((r["dependency"] == "-") == (r["registered_dependency"] == "-") for r in rows)
        tag = sum(r["dependency"] == r["registered_dependency"] for r in rows)
        owner = sum(r["owner"] == r["registered_component"] for r in rows)
        self.assertEqual((len(rows), kind, tag, owner), (56, 51, 47, 32))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-library-residual-dispositions/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'dispositions.tsv', 'facts.tsv', 'holdout.tsv', 'offline.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
