"""Check the MessagePack transaction destination and key length control."""
from pathlib import Path
import subprocess
import sys
import unittest


class OptionalTarget(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-011-i3918-optional-target"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5b6bf30 0x5b5f410 0x4e2e850 [34]',
            b'registered 1 313 293 293',
        ])
