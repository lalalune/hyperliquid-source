"""Replay of RE-008-i3928-staking-proposal-writers-115."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-proposal-writers-115"


class StakingProposalWriters(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_vendored_lock(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())

    def test_replay_matches_log(self):
        run = subprocess.run([sys.executable, str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout, (PACKET / "offline.log").read_text())
        self.assertEqual(run.stdout.count("rejected "), 4)

    def test_registered_windows_have_records(self):
        shard = json.loads((ROOT / "research/byte-windows/staking-proposal-writers.json").read_text())["windows"]
        records = {r["start"]: r["end"] for r in json.loads((PACKET / "records.json").read_text())["records"]}
        self.assertTrue(shard)
        for window in shard:
            self.assertEqual(records[window["start"]], window["end"])


if __name__ == "__main__":
    unittest.main()
