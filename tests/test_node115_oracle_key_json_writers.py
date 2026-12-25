"""Recheck the node #115 JSON writers of the reference oracle key, the action broadcaster and (u8, u64) sets."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-oracle-key-json-writers"


class OracleKeyJsonWriters(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 6 windows 11299 bytes", run.stdout)

    def test_shard_matches_the_census(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        shard = json.loads((ROOT / "research/byte-windows/oracle-key-json-writers.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])
        self.assertEqual({w["component"] for w in census if w["dependency"] is None}, {"action-wire", "risk"})


if __name__ == "__main__":
    unittest.main()
