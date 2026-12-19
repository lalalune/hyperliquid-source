"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class CritIgnores(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-crit-ignores"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x15039e0 CritMsgIgnores [719]",
            b"registered 1 869 779 769",
        ])
