import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-par-collect"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-par-collect.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class StorageParCollectTests(unittest.TestCase):
    def test_manifest_lock_and_windows(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=3, bytes=2471, relocations=54))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows],
                         [(0x231E880, 0x231EB8B), (0x231EB90, 0x231EF21), (0x231EF30, 0x231F23B)])
        for w, r in zip(windows, rec["records"]):
            self.assertEqual(w["dependency"], "vendored-crates")
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != r["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], r["source_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 24 bit controls", out)
        self.assertIn("LOCATION OK", out)
        self.assertEqual(out.count("NEGATIVE"), 26)


if __name__ == "__main__":
    unittest.main()
