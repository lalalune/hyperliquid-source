"""Check the threshold key and track the formatted decimal bytes."""
from pathlib import Path
import subprocess
import sys
import unittest


class AlertJsonNumber(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-alert-json-number"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"bucket_limit_mult_threshold 27 0x7e1c4f",
            b"reserve 11 decimal 0x4779320 copy 0x4778046",
            b"registered 1 1241 1170 1145",
        ])
