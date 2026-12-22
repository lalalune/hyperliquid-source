"""Check paired daily stream exits."""
from pathlib import Path
import subprocess
import sys
import unittest


class DailyLinerExits(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-daily-liner-exits"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x16e71a0 0x16e6f60 0x16fc520 0x16e5e90 0x16e6ff0',
            b'0x1c5f970 0x1c5dce0 0x2337a10 0x1c54340 0x1c5dd70',
            b'0x26b5490 0x26b1800 0x2337a10 0x26a8b80 0x26b1cc0',
            b'0x34ae830 0x34ac9d0 0x41d42a0 0x34a38e0 0x34aca60',
            b'0x36e0740 0x36dc870 0x41d42a0 0x36ceb70 0x36dcb80',
            b'0x475ccd0 0x475cbf0 0x4779700 0x475ca40 0x475cc80',
            b'0x4763890 0x47637b0 0x4779700 0x4763620 0x4763840',
            b'registered 7 2583 2002 1995',
        ])
