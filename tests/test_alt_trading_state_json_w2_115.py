"""Verify RE-010-alt-trading-state-json-trackers-and-value packet against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-010-alt-trading-state-json-trackers-and-value"
SHARD = ROOT / "research/byte-windows/alt-trading-state-json-w2.json"


class TestAltTradingStateJsonW2115(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PKT / "census.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified", proc.stdout)

    def test_zero_registry_and_shard_bound(self):
        lock = (PKT / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), doc["windows_total"])
        self.assertGreaterEqual(doc["windows_total"], 100)


if __name__ == "__main__":
    unittest.main()
