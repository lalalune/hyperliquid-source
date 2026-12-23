"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class FixedBoxBeforeRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-fixed-box-before-rows"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4356a50 2 0x4355430 0x64df4a0 0x3da3ce0 0x64df4a0 0x64df4a0 0x63f0a50 0x64df4a0 0x43580b0 0x63f0a50 0x64df4c0',
            b'registered 1 176 139 136',
        ])
