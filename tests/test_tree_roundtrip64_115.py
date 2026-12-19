"""Check the shared caller and value stride across the three functions."""
from pathlib import Path
import subprocess
import sys
import unittest


class TreeRoundTrip64(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tree-roundtrip64"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x516aa80 BTreeMap from deque",
            b"0x5ba10e0 Vec from tree",
            b"0x5255110 tree IntoIter cleanup",
            b"registered 3 1247 1119 1107",
        ])
