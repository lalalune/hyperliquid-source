"""Replay #115's begin_block on positions and orders."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-i3919-begin-block-active-run"


class BeginBlockActiveRun(unittest.TestCase):
    def test_runs_match_and_controls_are_detected(self):
        run = subprocess.run([sys.executable, "-B", PACKET / "verify.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("18 whole runs match", run.stdout)
        self.assertEqual(run.stdout.count("control 0x"), 5)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3919-begin-block-active-run/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../src/exchange/tests/data/begin_block_active_115.tsv', 'README.md', 'offline.log', 'order.txt', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
