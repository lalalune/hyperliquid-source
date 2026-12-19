"""Check two stream entries, all five drains and the tail transfer."""
from pathlib import Path
import subprocess
import sys
import unittest


class SpotIteratorPair(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-spot-iterator-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"pair 344 688 direct sites 11",
            b"advance [54, 86, 118, 166, 198]",
            b"registered 1 230 203 198",
        ])
