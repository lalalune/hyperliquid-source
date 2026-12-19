"""Check the settled result width through independent cleanup paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class SettledResultWidth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-settled-result-width"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"SettledOutcomeSpec 192 0x3da62a0 0x301bd10",
            b"SettledQuestionSpec 96 0x3da7ba0 0x301c380",
            b"registered 2 576 478 472",
        ])
