"""Recheck the node #115 pretty JSON writers of the margin tier table, u64 rings and the float pair."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-pretty-state-sequences"


class PrettyStateSequences(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 6 windows 8493 bytes", run.stdout)

    def test_shard_matches_the_census(self):
        census = json.loads((PKT / "census.json").read_text(encoding='utf-8'))["windows"]
        shard = json.loads((ROOT / "research/byte-windows/pretty-state-sequences.json").read_text(encoding='utf-8'))["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])
        self.assertTrue(all("serde_json::ser::" in w["symbol"] and w["dependency"] == "vendored-crates" for w in census))


if __name__ == "__main__":
    unittest.main()
