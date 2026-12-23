"""Recheck the node #115 order size JSON readers."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-json-size-readers"


class JsonSizeReaders(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 2 windows 3458 bytes", run.stdout)

    def test_extents(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        for start, size, record in ((0x4216900, 1729, "Deserialize"), (0x4217050, 1729, "Deserialize")):
            self.assertEqual(rows[start]["end"] - rows[start]["start"], size)
            self.assertIn(record, rows[start]["symbol"])


if __name__ == "__main__":
    unittest.main()
