"""Recheck the node #115 readers of the mempool rows."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-007-mempool-row-readers-58c4c20"


class MempoolRowReaders(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 2 windows 1471 bytes", run.stdout)

    def test_shard_matches_the_census_and_its_attribution(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        shard = json.loads((ROOT / "research/byte-windows/mempool-row-readers-58c4c20.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x58c4c20, 0x58c4f02), (0x58c5390, 0x58c566d)])
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])
        self.assertEqual({(w["component"], w["dependency"]) for w in census}, {("foundation", "vendored-crates")})


if __name__ == "__main__":
    unittest.main()
