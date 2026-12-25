"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class InnerHookLanding(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-inner-hook-landing"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a8c870 0 0x64df4a0 0x52489e0 0x64df4a0 0x64e1088 0x5a39fb0 0x64df4a0 0x64df4c0 0x64e1088 0x5a39fb0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 258 219 210',
        ])
