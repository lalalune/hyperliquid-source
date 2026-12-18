import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-secp256k1-error-display"
TARGET = ROOT / "artifacts/node/115/hl-node"


class Secp256k1ErrorDisplayTests(unittest.TestCase):
    def test_manifest_and_records(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=318, relocations=13))
        self.assertEqual([r["start"] for r in rec["records"]], [0x5C4DE90])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)


if __name__ == "__main__":
    unittest.main()
