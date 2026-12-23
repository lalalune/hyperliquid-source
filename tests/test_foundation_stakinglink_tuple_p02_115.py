"""Recheck the saved (User, StakingLink) MessagePack reader windows (foundation part 02 packet) against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-005-i3912-staking-link-tuple-p02"
SHARD = ROOT / "research/byte-windows/foundation-stakinglink-tuple-p02.json"


class StakingLinkTuple(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, str(PACKET / "census.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 5 windows 11049 bytes", run.stdout)

    def test_shard_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(SHARD.read_text())
        self.assertEqual([(w["start"], w["end"]) for w in shard["windows"]],
                         [(w["start"], w["end"]) for w in census["windows"]])
        self.assertEqual({(w["component"], w.get("dependency")) for w in shard["windows"]},
                         {("foundation", "vendored-crates")})
        for w in census["windows"]:
            self.assertIn("StakingLink", w["symbol"])


if __name__ == "__main__":
    unittest.main()
