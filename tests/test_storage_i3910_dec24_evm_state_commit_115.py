import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-evm-state-commit"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-evm-state-commit.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x38C3240, 0x38C3A91)]


class StorageEvmStateCommitTests(unittest.TestCase):
    def test_manifest_and_windows(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=2129, relocations=35))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], EXTENTS)
        for window, record in zip(windows, rec["records"]):
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
            orig = window
            while orig["source"]["body_sha256"] != record["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], record["source_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()
