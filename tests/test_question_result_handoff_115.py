"""Trace all three validation outputs into the application payload."""
from pathlib import Path
import subprocess
import sys
import unittest


class QuestionResultHandoff(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-question-result-handoff"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2c5d0f0 0xb0 120 8",
            b"0x55d6ab0 0x80 120 8",
            b"0x55d6d60 0x80 120 8",
            b"registered 2 1246 1166 1154",
        ])
