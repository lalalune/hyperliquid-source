"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ByteSixtyEightLanding(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-byte-sixty-eight-landing"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2aa6a40 1 0x2ac3a80 0x64e5be0 0x64df4a0 0x2aaf620 0x64df4a0 0x63f0a50 0x2abaac0 0x63f0a50 0x64df4c0',
            b'0x5a45a90 1 0x5a57e10 0x64e5be0 0x64df4a0 0x5a4b050 0x64df4a0 0x63f0a50 0x5a50e20 0x63f0a50 0x64df4c0',
            b'registered 2 306 249 234',
        ])
