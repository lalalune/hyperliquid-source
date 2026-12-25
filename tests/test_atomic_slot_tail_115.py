"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class AtomicSlotTail(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-atomic-slot-tail"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x1616d70 0 0x64e1a08',
            b'0x1434b30 0 0x64df7f8',
            b'0x1447580 0 0x64dfb40',
            b'registered 3 63 51 51',
        ])
