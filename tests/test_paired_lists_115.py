"""Check both stack prefixes and the fixed node size."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedLists(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-paired-lists"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3b9072e 0x3d02d60 prefix 104 40-byte control [174, 337]",
            b"0x3f132f4 0x3f34360 prefix 112 40-byte control [177, 337]",
            b"registered 2 971 933 931",
        ])
