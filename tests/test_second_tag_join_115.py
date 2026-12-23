"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SecondTagJoin(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-second-tag-join"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36d6d40 6 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3d03a40 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3f349c0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 3 699 639 639',
        ])
