"""Check the three scale tuple byte paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class ScaleTupleByte(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-i3916-scale-tuple-byte"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x25df300 0x233f930 0x6431fb0 0x25ebcc0',
            b'0x46a79a0 0x3b6d680 0x6490610 0x46de1d0',
            b'0x50bee80 0x4e17120 0x64a0180 0x50d9400',
            b'registered 3 498 440 438',
        ])
