"""RE-002-i11389-p18-oid-to-key: replay of the order book oid_to_key pretty JSON writer against node 115 (no build, no execution)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p18-oid-to-key"
SHARD = ROOT / "research/byte-windows/vendored-p18-oid-to-key.json"


class OidToKeyTests(unittest.TestCase):
    def test_replay_and_controls(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0x4669a80 1707 bytes 1600 raw equal 27 fields 0 lsda", r.stdout)
        self.assertIn("verified 1 functions 1707 bytes", r.stdout)
        self.assertIn("controls rejected: 7", r.stdout)

    def test_shard_matches_records(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        (w,) = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        (m,) = rec["models"]
        self.assertEqual((w["start"], w["end"]), (int(m["address"], 16), int(m["end"], 16)))
        orig = w
        while isinstance(orig, dict) and orig["source"]["body_sha256"] != m["body_sha256"] and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["body_sha256"], m["body_sha256"])
        self.assertEqual(w["target_body_sha256"], m["target_body_sha256"])
        self.assertEqual(w["dependency"], "vendored-crates")
        self.assertIn("oid_to_key", w["label"])

    def test_two_u64_writer_copies_are_bound(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        targets = {r["target"] for r in rec["referents"]}
        self.assertTrue({"0x37be790", "0x4504e20", "0x4713ba0"} <= targets)


if __name__ == "__main__":
    unittest.main()
