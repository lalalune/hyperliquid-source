"""Check both epoch_values callers and map destinations."""
from pathlib import Path
import subprocess
import sys
import unittest


class EpochPretty(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-008-i3928-epoch-pretty"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5aeafe0 initial_round round_to_val 9 [94, 128]",
            b"0x5aeb300 initial_round round_to_val 3 [94, 128]",
            b"registered 2 542 478 470",
        ])
