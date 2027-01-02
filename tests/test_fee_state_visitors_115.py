"""RE-004 issue 3913: replay the fee state visitor packet (3 windows, 2847 B)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-fee-state-visitors"


class FeeStateVisitorTests(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, "-P", str(PACKET / "select.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("verified 3 windows 2847 bytes 2794 raw-equal", out)


if __name__ == "__main__":
    unittest.main()
