import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-storage-snapshot-fold"
TARGET = ROOT / "artifacts/node/115/hl-node"


class StorageSnapshotFoldTests(unittest.TestCase):
    def test_manifest_and_records(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(rec["total"], dict(windows=1, bytes=403, relocations=5))
        self.assertEqual([r["start"] for r in rec["records"]], [0x2702D20])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)


if __name__ == "__main__":
    unittest.main()
