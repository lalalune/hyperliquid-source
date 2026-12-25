"""Recheck the node #115 time-field JSON writer of the open order (0x260d6a0)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-p11-open-order-time-field"


class P11OpenOrderTimeField(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 307 bytes 267 raw-equal", run.stdout)

    def test_shard_matches_the_census(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        shard = json.loads((ROOT / "research/byte-windows/fp-p11-open-order-time-field.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])
        self.assertEqual({(w["component"], w["dependency"]) for w in census}, {("foundation", "vendored-crates")})


if __name__ == "__main__":
    unittest.main()
