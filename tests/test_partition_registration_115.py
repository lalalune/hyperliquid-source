"""Replay the six predicate and stride combinations."""
from pathlib import Path
import subprocess
import sys
import unittest


class PartitionRegistration(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-partition-registration"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x4dce3e3 0x57f2c40 stride 24 inclusive 228 strict 226",
            b"0x4dce7fa 0x57f2b50 stride 32 inclusive 234 strict 250",
            b"0x4dce4ca 0x57f35c0 stride 64 inclusive 234 strict 250",
            b"registered 3 696 696 696",
        ])
