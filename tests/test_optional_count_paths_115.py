"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class OptionalCountPaths(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-optional-count-paths"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4f34aa0 2 0x64e4f98 0x64e4fa0 0x64e4cb8',
            b'0x57e44e0 3 0x64e4f98 0x64e4fa0 0x64e4cb8',
            b'0x5956b80 6 0x64e4f98 0x64e4fa0 0x64e4cb8',
            b'compared 3 registered 0 444 384 372',
        ])
