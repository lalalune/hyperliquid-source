"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NotificationCountGuard(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-notification-count-guard"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a3d650 5 0x5963c70 0x64ebf98 0x64e01f8 0x64ebf98 0x63f0a50 0x64df4c0',
            b'registered 1 128 109 104',
        ])
