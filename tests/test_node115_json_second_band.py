"""Recheck the node #115 second-band JSON readers rebuilt from the alt-state and vendored-p05 harnesses."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-json-second-band"


class JsonSecondBand(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 11 windows 24623 bytes", run.stdout)

    def test_staking_readers_keep_their_component(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        for start, size, record in ((0x408C260, 8764, "Staking"), (0x40D3500, 4852, "CValidatorStakes"), (0x40DAED0, 3919, "EpochState")):
            w = rows[start]
            self.assertEqual((w["end"] - w["start"], w["component"], w["dependency"]), (size, "staking", "vendored-crates"))
            self.assertIn(record, w["symbol"])


if __name__ == "__main__":
    unittest.main()
