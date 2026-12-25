"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class WeakAfterDynamic(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-weak-after-dynamic"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a8f070 0 0x565c0c0 0x64e1588 0x64df4a0 0x64df4a0 0x64df4a0 0x64e1588 0x5a3eac0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'compared 1 registered 0 306 274 266',
        ])
