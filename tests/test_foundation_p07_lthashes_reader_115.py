"""Recheck the node #115 read_from_file::<LtHashes> reader of foundation part 7."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-foundation-p07-lthashes-reader"
SHARD = ROOT / "research/byte-windows/foundation-p07-lthashes-reader.json"


class FoundationP07LtHashesReader(unittest.TestCase):
    def test_saved_body_and_flip_control(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 901 bytes 811 raw-equal", run.stdout)

    def test_window_matches_census_and_caller_component(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x422E730, 0x422EAB5)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x422E730, 0x422EAB5)])
        self.assertEqual(shard[0]["component"], "evm")
        self.assertNotIn("dependency", shard[0])
        self.assertIn("0x38c2690", shard[0]["label"])
        self.assertIn("stand-in", shard[0]["label"])

    def test_log_records_the_single_caller(self):
        self.assertIn("0x422e730: 1 direct sites: 0x38c2749 in 0x38c2690", (PKT / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
