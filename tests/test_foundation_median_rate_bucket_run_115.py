"""Check RE-001-node115-median-rate-bucket-run against node #115."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "research/work-items/RE-001-node115-median-rate-bucket-run"
PACKET = ROOT / NAME
SHARD = ROOT / "research/byte-windows/foundation-median-rate-bucket-run.json"


class MedianRateBucketRunTests(unittest.TestCase):
    def test_saved_bodies_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("0x3673a10 median_risk_free_rate bucket step: 360/360 outside 2 relocations", run.stdout)
        self.assertIn("0x422c960 BucketDecision::run instance: 1510/1510 outside 42 relocations", run.stdout)
        self.assertIn("byte controls rejected: 1870/1870", run.stdout)
        self.assertIn(run.stdout, (PACKET / "offline.log").read_text())

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_registered_windows(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in windows],
                         [(r["start"], r["end"], r["component"]) for r in records])
        self.assertEqual([w["component"] for w in windows], ["exchange", "foundation"])
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            path = NAME + "/" + name
            self.assertEqual(pins[path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
