"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class StackTailSelector(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-stack-tail-selector"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36ce220 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3cee850 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 2 388 356 356',
        ])
