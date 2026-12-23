"""Check the health status table and null tag."""
from pathlib import Path
import subprocess
import sys
import unittest


class HealthEntry(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-i3916-health-entry"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ebed90 0x2f0fd90 0x2edeef0 [20, 158, 68, 113]',
            b'registered 1 474 443 434',
        ])
