"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class EqualSizeScratchLifetimes(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-equal-size-scratch-lifetimes"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x298a630 1 0x64df480 0x64df480 0x64df4a0 0x298a490 0x64df4a0 0x64df498 0x64df498 0x64df4a0 0x63f0a50',
            b'0x5469310 1 0x64df480 0x64df480 0x64df4a0 0x5860570 0x928e78 0x64df4a0 0x64df498 0x64df498 0x64df4a0 0x63f0a50',
            b'registered 2 424 350 348',
        ])
