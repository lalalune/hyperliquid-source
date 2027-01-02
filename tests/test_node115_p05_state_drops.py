"""Recheck the saved agent-tracker drop-glue windows of rust-core part 05 against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-p05-state-drops"


class P05StateDrops(unittest.TestCase):
    def test_saved_bodies(self):
        run = subprocess.run([sys.executable, str(PACKET / "replay.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_registry_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        wins = {(w["start"], w["end"]) for w in census["windows"]}
        mine = set()
        for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(f.read_text()).get("windows", []):
                if w["id"].startswith("node115-p05-state-drops-"):
                    mine.add((w["start"], w["end"]))
        self.assertTrue(wins)
        self.assertEqual(mine, wins)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
