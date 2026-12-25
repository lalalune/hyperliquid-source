"""Check the prefix guard, tag comparison and both tail arguments."""
from pathlib import Path
import subprocess
import sys
import unittest


class ActionPrefixDispatch(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-action-prefix-dispatch"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2c91f80 2 0x2c85af0 0x2c94f00',
            b'0x2c92600 2 0x2c89630 0x2c94f00',
            b'0x562c7f0 4 0x5622a70 0x5630000',
            b'0x2c92f40 2 0x2c89630 0x2c94f00',
            b'0x562da70 6 0x5625690 0x5630000',
            b'registered 5 175 145 135',
        ])
