"""Replay #115's cancel of a due scheduleCancel on stored trigger orders."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-scheduled-cancel-triggers"


class ScheduledCancelTriggers(unittest.TestCase):
    def test_runs_match_and_controls_are_detected(self):
        run = subprocess.run([sys.executable, "-B", PACKET / "verify.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("5 runs match target.txt", run.stdout)
        self.assertEqual(run.stdout.count("control 0x"), 3)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if line.strip()), ['README.md', 'cancel_world.py', 'offline.log', 'target.txt', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
