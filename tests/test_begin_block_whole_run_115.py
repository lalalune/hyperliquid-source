"""Replay #115's begin_block from entry to return."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-i3919-begin-block-whole-run"


class BeginBlockWholeRun(unittest.TestCase):
    def test_runs_match_and_controls_are_detected(self):
        run = subprocess.run([sys.executable, "-B", PACKET / "verify.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("16 whole runs match target.txt", run.stdout)
        self.assertEqual(run.stdout.count("control 0x"), 5)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'offline.log', 'README.md', 'target.txt', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
