"""Check the extraData key and reject the earlier four-byte key."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyExtraData(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-extra-data"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"extraData 9 0x40",
            b"registered 1 201 171 169",
        ])
