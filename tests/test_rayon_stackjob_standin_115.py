"""rayon StackJob drop 0x29f2090 rebuilt from a layout stand-in matches node #115 outside relocations (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-rayon-stackjob-standin"


class RayonStackJobStandIn115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, str(PACKET / "census.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split(chr(10), 1)[1])
        self.assertIn("1 windows, 334 bytes, all relocation-qualified", done.stdout)
        doc = json.loads((PACKET / "census.json").read_text())
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        mine = {w["start"]: w for w in reg if w["id"].startswith("node115-rjsj-")}
        self.assertEqual(sorted(mine), sorted(r["start"] for r in doc["records"]))
        self.assertFalse([w["id"] for w in reg if w["start"] in mine and not w["id"].startswith("node115-rjsj-")])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in mine.values()))


if __name__ == "__main__":
    unittest.main()
