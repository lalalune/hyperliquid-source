"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrefixMapErrors(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-prefix-map-errors"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3021ae0 0x658ab4 3 64',
            b'0x3022ff0 0x658d54 3 64',
            b'0x3022680 0x658c20 3 96',
            b'registered 3 841 766 757',
        ])
