"""Replay the connection completion slices without executing the captured node."""
from pathlib import Path
import subprocess
import sys
import unittest


class ConnectionCompletion(unittest.TestCase):
    def test_pinned_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-connection-completion"
        result = subprocess.run(
            [sys.executable, str(packet / "verify.py")],
            cwd=root, stdout=subprocess.PIPE, check=True,
        )
        self.assertEqual(result.stdout, (packet / "offline.log").read_bytes())
        self.assertTrue(result.stdout.endswith(b"rejected mutations 564\n"))

    def test_clock_unwind(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-connection-completion"
        result = subprocess.run(
            [sys.executable, "-B", str(packet / "unwind.py")],
            cwd=root, stdout=subprocess.PIPE, check=True,
        )
        self.assertEqual(result.stdout, (packet / "unwind.log").read_bytes())
        rows = result.stdout.splitlines()
        self.assertEqual(sum(row.startswith(b"clock ") for row in rows), 4)
        self.assertEqual(sum(row.startswith(b"rejected ") for row in rows), 6)
        for target in (b"0x5a8c9f0", b"0x5a8ec60"):
            self.assertEqual(sum(row.endswith(b"target=" + target) for row in rows), 4)
