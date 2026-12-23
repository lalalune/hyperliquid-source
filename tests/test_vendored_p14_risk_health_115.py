"""Replay RE-002-node115-part-vendored-crates-14-risk-health against node #115 (#11389)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-14-risk-health"


class RiskHealth(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, str(PACKET / "packet.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("1 functions, 474 bytes, 443 raw-equal, from 1 compiled bodies", run.stdout)
        self.assertIn("negative controls rejected: 4/4", run.stdout)
        plan = json.loads((PACKET / "plan.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        windows = json.loads((ROOT / plan["shard"]).read_text())["windows"]
        # The window was dropped from the registry as a duplicate (merge 855a03e3e8): the same extent is
        # registered from source as node115-health-entry-2ebed90 (RE-007-i3916-health-entry).
        self.assertEqual(windows, [])
        self.assertEqual([r["start"] for r in records], [0x2ebed90])


if __name__ == "__main__":
    unittest.main()
