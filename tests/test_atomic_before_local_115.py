"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class AtomicBeforeLocal(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-atomic-before-local"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4355430 7 0x43559d0 0x64e6cd8 0x43549d0 0x64e4fb0 0x64df4a0 0x64df4a0 0x64df4a0 0x64e6cd8 0x43549d0 0x43560d0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 287 239 235',
        ])
