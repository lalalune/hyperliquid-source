"""Owner evidence for the functions allocated to vendored crates matches node #115 (Refs 3929)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-vendored-crates-owner-evidence"


class VendoredCratesOwnerEvidence115Test(unittest.TestCase):
    def test_table_and_negative_controls(self):
        done = subprocess.run([sys.executable, str(PACKET / "inventory.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
