"""Check the two input spans and collect_seq item counts."""
from pathlib import Path
import subprocess
import sys
import unittest


class DelayReportSlices(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-delay-report-slices"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"two slices 4225 width 48 second field 24",
            b"payload 0x4771750 reserve 14",
            b"registered 1 2988 2892 2888",
        ])
