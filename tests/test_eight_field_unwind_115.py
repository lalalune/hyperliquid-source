"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class EightFieldUnwind(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-eight-field-unwind"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x51c16d0 1 0x51c8640 0x51b5da0 0x51af470 0x51af0f0 0x51af330 0x51c8400 0x51af230 0x51b1ab0 0x51b5da0 0x51af470 0x51af0f0 0x51af330 0x51c8400 0x51af230 0x51b1ab0 0x63f0a50 0x64df4c0',
            b'registered 1 240 179 172',
        ])
