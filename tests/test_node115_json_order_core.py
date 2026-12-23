"""Recheck the node #115 OrderCore JSON readers."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-json-order-core"


class JsonOrderCore(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 windows 16206 bytes", run.stdout)

    def test_large_readers(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        for start, size, record in ((0x3FE29B0, 7680, "OrderCore"), (0x4068410, 7680, "OrderCore")):
            self.assertEqual(rows[start]["end"] - rows[start]["start"], size)
            self.assertIn(record, rows[start]["symbol"])


if __name__ == "__main__":
    unittest.main()
