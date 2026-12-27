import hashlib
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-002-node115-core-owner-corrections-1"


class TestCoreOwnerCorrections1(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-core-owner-corrections-1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'correct.py', 'offline.log', 'owners.json', 'scan.tsv'])
        for line in (PKG / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((PKG / rel).read_bytes()).hexdigest(), digest, rel)

    def test_corrections_hold(self):
        res = subprocess.run(["python3", str(PKG / "correct.py")], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("corrections=3 bytes=848", res.stdout)
        rows = json.loads((PKG / "owners.json").read_text())["corrections"]
        self.assertEqual({r["to"] for r in rows}, {"vendored-crates"})

    def test_scan_has_no_serde_left(self):
        res = subprocess.run(["python3", str(PKG / "correct.py"), "--scan"], cwd=ROOT, capture_output=True, text=True, check=True)
        crates = [ln.split(chr(9))[5] for ln in res.stdout.splitlines() if ln]
        self.assertNotIn("serde", crates)


if __name__ == "__main__":
    unittest.main()
