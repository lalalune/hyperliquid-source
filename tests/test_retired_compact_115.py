"""Check retired signer field order and width controls."""
from pathlib import Path
import subprocess
import sys
import unittest


class RetiredCompact(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-008-i3928-retired-compact"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5612de0 0x52e9950 [132, 206]',
            b'registered 1 332 301 296',
        ])
