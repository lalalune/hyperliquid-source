"""Replay RE-002-node115-part-vendored-crates-14-risk-health against node #115 (#11389)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registered_owner  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-14-risk-health"


class RiskHealth(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'offline.log', 'packet.py', 'plan.json', 'README.md', 'records.json'})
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
        # The shard holds only packet records; a record missing from it must be
        # registered once by another packet over the same complete extent.
        spans = [(r["start"], r["end"]) for r in records]
        self.assertTrue(all((w["start"], w["end"]) in spans for w in windows))
        registry = registered_owner.registry_windows(ROOT)
        for r in records:
            registered_owner.owner(registry, r["start"], r["end"])


if __name__ == "__main__":
    unittest.main()
