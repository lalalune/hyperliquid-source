"""Compare caller line and column forwarding."""
from pathlib import Path
import subprocess
import sys
import unittest


class EvmLocation(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-evm-location"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"line +16 vs column +20 at byte 9",
            b"registered 1 58 55 54",
        ])
