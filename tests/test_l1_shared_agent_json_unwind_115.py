"""Recheck AgentTracker JSON reader evidence against the authenticated #115 image."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-agent-json-unwind"


class AgentReader(unittest.TestCase):
    def test_reader_data_and_unwind(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                                cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, (PACKET / "replay.log").read_text())

    def test_registration(self):
        index = json.loads((ROOT / "research/data-windows.json").read_bytes())
        shard = "research/data-windows/l1-shared-agent-json-unwind.json"
        self.assertEqual(index["shards"].count(shard), 1)
        windows = json.loads((ROOT / shard).read_bytes())["data_windows"]
        self.assertEqual([(w["address"], w["size"]) for w in windows], [
            (0x7c299a, 18), (0x7c29ac, 20), (0x7c29c0, 13), (0x7c29cd, 20),
            (0x7c29e1, 30), (0x1289368, 84), (0x3271e4, 436)])
