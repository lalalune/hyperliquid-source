"""Recheck the node #115 JSON reader of the spot clearinghouse state."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-007-risk-spot-clearinghouse-json"
SHARD = ROOT / "research/byte-windows/risk-spot-clearinghouse-json.json"


class RiskSpotClearinghouseJson(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        doc = json.loads((PKT / "census.json").read_text(encoding='utf-8'))
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", run.stdout)

    def test_window(self):
        row, = json.loads((PKT / "census.json").read_text(encoding='utf-8'))["windows"]
        window, = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        self.assertEqual((row["start"], row["end"] - row["start"], row["component"], row["dependency"]), (0x406A900, 17755, "risk", None))
        self.assertEqual((window["start"], window["end"], window["component"]), (row["start"], row["end"], "risk"))
        self.assertIn("SpotClearinghouse", window["label"])


if __name__ == "__main__":
    unittest.main()
