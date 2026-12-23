"""Recheck the node #115 collection bodies of the validator signature maps."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-signature-map-collection-bodies"


class SignatureMapCollectionBodies(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 windows 7930 bytes", run.stdout)

    def test_shard_matches_the_census(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        shard = json.loads((ROOT / "research/byte-windows/signature-map-collection-bodies.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])

    def test_library_bodies_are_not_credited_to_staking(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        self.assertEqual({(w["component"], w["dependency"]) for w in census}, {("foundation", "rust-alloc")})
        self.assertEqual({w["start"] for w in census}, {0x4cccd80, 0x4d12930, 0x59d42b0, 0x59d5780})


if __name__ == "__main__":
    unittest.main()
