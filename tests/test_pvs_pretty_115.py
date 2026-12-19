"""Check both numeric entries and the ParentVaultState field."""
from pathlib import Path
import subprocess
import sys
import unittest


class PvsPretty(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3925-pvs-pretty"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5b064c0 mptc ptc [90, 117, 131]",
            b"registered 1 274 242 238",
        ])
