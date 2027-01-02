import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-key-value-texts"
TARGET = ROOT / "artifacts/node/115/hl-node"


class KeyValueTextsTests(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_bodies_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 functions 1093 bytes", run.stdout)
        self.assertIn("controls rejected: 7 not applicable: 2", run.stdout)


if __name__ == "__main__":
    unittest.main()
