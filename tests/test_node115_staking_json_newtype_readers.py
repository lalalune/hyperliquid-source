"""Recheck the node #115 staking and exchange-state JSON readers matched by their newtype fields."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-staking-json-newtype-readers"
READERS = {0x4050b60: "struct ActionTracker with 4 elements"}


class StakingJsonNewtypeReaders(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 5 windows 11340 bytes", run.stdout)

    def test_shard_matches_the_census(self):
        census = json.loads((PKT / "census.json").read_text())["windows"]
        shard = json.loads((ROOT / "research/byte-windows/staking-json-newtype-readers.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard], [(w["start"], w["end"], w["component"]) for w in census])

    def test_credited_records_are_named_by_the_target(self):
        names = {}
        for line in (ROOT / "research/work-items/RE-001-node115-decoder-type-names/functions.tsv").read_text().splitlines()[1:]:
            x = line.split("\t")
            names[int(x[0], 16)] = x[2]
        census = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        self.assertEqual({a for a, w in census.items() if w["dependency"] is None}, set(READERS))
        for start, text in READERS.items():
            self.assertEqual(names[start], text)
            self.assertIn("::" + text.split()[1] + " as ", census[start]["symbol"])


if __name__ == "__main__":
    unittest.main()
