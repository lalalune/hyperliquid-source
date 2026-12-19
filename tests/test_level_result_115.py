"""Test equal-stride alternatives and the wider row."""
from pathlib import Path
import subprocess
import sys
import unittest


class LevelResult(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-level-result"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"key bytes 40 vectors 4 same body 308",
            b"key bytes 88 vectors 2 same body 308",
            b"144-byte control 302",
            b"0x2dedc50 0x2d73e10 calls 4",
            b"0x2def020 0x2d6f880 calls 4",
            b"registered 2 616 564 560",
        ])
