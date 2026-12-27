import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-core-owner-corrections-6"


class CoreOwnerCorrections6(unittest.TestCase):
    def test_check(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("73 windows, 18643 bytes, 0 failures", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'check.py', 'owners.json', 'offline.log', 'apply.log', 'tests.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
