"""Re-read the BTreeMap bulk_push windows against node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class OwnedTreeBulkPush(unittest.TestCase):
    def test_check(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-owned-tree-bulk-push"
        tool = root / "research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py"
        log = subprocess.check_output([sys.executable, "-B", str(tool), str(packet), "--check"], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertIn(b"2 functions, 6238 bytes", log)
