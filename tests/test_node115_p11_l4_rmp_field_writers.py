"""Recheck the four rmp-serde field writers of the L4 order MessagePack record (RE-002-node115-p11-l4-rmp-field-writers)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-p11-l4-rmp-field-writers"


class P11L4RmpFieldWriters(unittest.TestCase):
    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "compare.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('"functions": 4, "bytes": 668, "raw_equal": 600', run.stdout)

    def test_shard_matches_the_comparison(self):
        records = json.loads((PKT / "comparison.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-p11-l4-rmp-field-writers.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(r["start"], r["end"]) for r in records])
        self.assertEqual({(w["component"], w["dependency"]) for w in shard}, {("foundation", "vendored-crates")})
        self.assertEqual([w["start"] for w in shard], [0x260e470, 0x260eef0, 0x260ee30, 0x260fa80])


if __name__ == "__main__":
    unittest.main()
