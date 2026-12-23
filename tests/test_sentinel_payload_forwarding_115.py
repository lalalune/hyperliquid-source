"""Replay the comparison and its recorded log."""
"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SentinelPayloadForwarding(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-sentinel-payload-forwarding"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x23fade0 1 0x194c500 0x2399cf0',
            b'0x23faf80 1 0x1a31200 0x2399bb0',
            b'0x38d03a0 1 0x31a8300 0x3877250',
            b'0x38d0540 1 0x3157750 0x3877390',
            b'0x5918260 1 0x4c02160 0x58c2440',
            b'0x5918400 1 0x4a20980 0x58c25f0',
            b'registered 6 504 456 456',
        ])


class SentinelPayloadForwarding_main(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-sentinel-payload-forwarding"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x23fade0 1 0x194c500 0x2399cf0',
            b'0x23faf80 1 0x1a31200 0x2399bb0',
            b'0x38d03a0 1 0x31a8300 0x3877250',
            b'0x38d0540 1 0x3157750 0x3877390',
            b'0x5918260 1 0x4c02160 0x58c2440',
            b'0x5918400 1 0x4a20980 0x58c25f0',
            b'registered 2 168 152 152',
        ])
