"""Check both failure edges to the shared RawValue result cleanup."""
from pathlib import Path
import subprocess
import sys
import unittest


class RpcResultDrop(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-rpc-result-drop"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5bdbdd0 0x5bdbe07 jne 0x5bdbe20",
            b"0x5bdbf30 0x5bdcb99 je 0x5bdcbb4",
            b"registered 1 293 275 269",
        ])
