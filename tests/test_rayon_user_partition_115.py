"""Check the shared count, split descriptors and serial per-user step."""
from pathlib import Path
import subprocess
import sys
import unittest


class RayonUserPartition(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-rayon-user-partition"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"counts 1 257 field 32 step 112",
            b"worker 0x3b91230 serial 0x3674a40",
            b"registered 1 318 290 290",
        ])
