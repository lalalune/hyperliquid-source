"""Re-read the UserState JSON reader window against node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class UserStateJson(unittest.TestCase):
    def test_check(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-node115-user-state-json"
        tool = root / "research/work-items/RE-010-node115-ledger-delta-json/packet.py"
        log = subprocess.check_output([sys.executable, "-B", str(tool), str(packet), "--check"], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertIn(b"1 functions, 5959 bytes", log)
