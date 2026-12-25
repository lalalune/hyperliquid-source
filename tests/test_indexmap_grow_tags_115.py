"""Check clone capacities and the residual growth predicate."""
from pathlib import Path
import subprocess
import sys
import unittest


class IndexmapGrowTags(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-indexmap-grow-tags"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4ed0440 104 0x5b51ac0 0x4e4e020',
            b'0x4ed0600 112 0x5b52100 0x4e4e8e0',
            b'0x4ed1190 160 0x5b54240 0x4e4ea40',
            b'0x4ed1520 56 0x5b52f70 0x4e4efb0',
            b'0x4ed16e0 56 0x5b537a0 0x4e4f1e0',
            b'0x4ed1ae0 56 0x5b539b0 0x4e4d760',
            b'0x4ed1ca0 56 0x5b54790 0x4e4f980',
            b'0x4ed1e60 160 0x5b534f0 0x4e4f770',
            b'0x4ed2250 256 0x5b528b0 0x4e4ddb0',
            b'0x4ed2410 120 0x5b52530 0x4e4f850',
            b'0x4ed25d0 64 0x5b51ee0 0x4e4e0f0',
            b'0x4ed29b0 48 0x5b540a0 0x4e4d890',
            b'0x4ed2d90 96 0x5b52b10 0x4e501c0',
            b'0x4ed2f50 96 0x5b518c0 0x4e4e470',
            b'0x4ed3110 192 0x5b53180 0x4e500e0',
            b'0x4ed32d0 152 0x5b515c0 0x4e4e7a0',
            b'0x4ed3490 72 0x5b54a80 0x4e4f3e0',
            b'0x4ed3650 112 0x5b53c40 0x4e4eee0',
            b'registered 18 7938 7077 7020',
        ])
