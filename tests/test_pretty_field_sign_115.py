"""Check the signed and unsigned pretty JSON fields."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyFieldSign(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-field-sign"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x37ba570 pma 0x41d5380 1',
            b'0x44f43f0 o 0x37be790 2',
            b'compared 2 registered 1 386 326 322',
        ])
