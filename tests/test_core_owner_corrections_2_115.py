import hashlib
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-002-node115-core-owner-corrections-2"


class TestCoreOwnerCorrections2(unittest.TestCase):
    def test_manifest(self):
        for line in (PKG / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((PKG / rel).read_bytes()).hexdigest(), digest, rel)

    def test_corrections_hold(self):
        res = subprocess.run(["python3", str(PKG / "correct.py")], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("corrections=3 bytes=90", res.stdout)
        rows = json.loads((PKG / "owners.json").read_text())["corrections"]
        self.assertEqual({r["to"] for r in rows}, {"rust-std"})

    def test_scan_is_empty(self):
        res = subprocess.run(["python3", str(PKG / "correct.py"), "--scan"], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
