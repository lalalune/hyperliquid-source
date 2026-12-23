"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NestedPairTermination(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-nested-pair-termination"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2dfa400 1 0x2dde540 0x2dd8a20 0x2e066f0 0x2dd8a20 0x2e066f0 0x63f0a50 0x64df4c0 0x64df4c0',
            b'registered 1 85 57 53',
        ])
