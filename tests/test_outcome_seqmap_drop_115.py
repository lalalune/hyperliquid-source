"""Check map and row storage cleanup against eight caller sites."""
from pathlib import Path
import subprocess
import sys
import unittest


class OutcomeSeqMapDrop(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-outcome-seqmap-drop"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"sites 8 bucket counts 31 element step 192",
            b"drain 0x23248a0 cleanup 0x1893e40",
            b"registered 1 168 139 136",
        ])
