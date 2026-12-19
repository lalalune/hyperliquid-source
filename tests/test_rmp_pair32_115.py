"""Check paired calls and reject the neighboring sixteen byte stride."""
from pathlib import Path
import subprocess
import sys
import unittest


class RmpPair32(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-rmp-pair32"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x52f0a10 0x5a0b0a0 0x93a162",
            b"0x52f4110 0x4d7b600 0x915f84",
            b"0x52f4ac0 0x5915b40 0x937ad8",
            b"0x52fcd20 0x5915330 0x937ad8",
            b"registered 4 1992 1903 1880",
        ])
