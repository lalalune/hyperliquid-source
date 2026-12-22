"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class DuplicatedLandingTail(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-duplicated-landing-tail"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a5b750 7 0x5a5b3b0 0x64e7208 0x5a5b3b0 0x64e7208 0x5a51a80 0x5a41a80 0x64e7208 0x5a51a80 0x64e7208 0x5a51a80 0x63f0a50 0x64df4c0',
            b'registered 1 0 0 unmatched extent 292 304',
        ])
