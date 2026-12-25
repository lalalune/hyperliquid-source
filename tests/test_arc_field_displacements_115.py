"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ArcFieldDisplacements(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-arc-field-displacements"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x22fca20 0x2326b60 32 0x64e4cb8 0x23121e0',
            b'0x2301050 0x2328510 48 0x64e4cb8 0x23121e0',
            b'registered 2 136 100 96',
        ])
