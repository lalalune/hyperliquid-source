"""RE-001 #3925: the receiver of the createVault and distribution handlers of node #115."""
import csv
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-handler-owners"


class VaultsHandlerOwners(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-handler-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'decisions.tsv', 'flow.py', 'offline.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_log_is_reproduced_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-800:] + done.stderr[-800:])
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text())
        self.assertEqual(done.stdout.count("ok   refused: "), 4)

    def test_no_row_claims_vaults(self):
        rows = list(csv.DictReader((PACKET / "decisions.tsv").open(), delimiter="\t"))
        self.assertEqual([r["owner_by_evidence"] for r in rows], ["exchange"] * 6 + ["undecided"] * 2)
        self.assertTrue(all(r["strength"] == ("probable" if r["owner_by_evidence"] == "exchange" else "weak") for r in rows))


if __name__ == "__main__":
    unittest.main()
