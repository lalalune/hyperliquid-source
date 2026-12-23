"""Recheck the saved UserData MessagePack reader windows (foundation part 02 packet) against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-008-alt-userdata-reader-p02"
SHARD = ROOT / "research/byte-windows/orderbook-userdata-reader-p02.json"


class UserDataReader(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, str(PACKET / "census.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 6 windows 17601 bytes", run.stdout)

    def test_shard_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(SHARD.read_text())
        self.assertEqual([(w["start"], w["end"]) for w in shard["windows"]],
                         [(w["start"], w["end"]) for w in census["windows"]])
        self.assertEqual({w["component"] for w in shard["windows"]}, {"orderbook"})

    def test_sole_caller_attribution_lies_in_reader_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        readers = [w for w in census["windows"] if "attribution" not in w]
        visitors = [w for w in census["windows"] if "attribution" in w]
        self.assertEqual((len(readers), len(visitors)), (3, 3))
        for w in visitors:
            self.assertEqual(w["attribution"]["rule"], "sole-caller")
            for c in w["attribution"]["callers"]:
                self.assertTrue(any(r["start"] <= int(c, 16) < r["end"] for r in readers), c)


if __name__ == "__main__":
    unittest.main()
