"""RE-010 #3914. Check both readers against the saved compiler output."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3914-agent-owner-table"


class AgentOwnerTable(unittest.TestCase):
    def test_probe_and_nonce_references(self):
        result = subprocess.check_output([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT)
        self.assertEqual(result, (PACKET / "records.json").read_bytes())
        self.assertEqual(json.loads(result)["controls"], 75)

    def test_one_complete_readonly_symbol(self):
        registry = json.loads((ROOT / "research/data-windows.json").read_bytes())
        shard = "research/data-windows/l1-shared-agent-owner-table.json"
        self.assertEqual(registry["shards"].count(shard), 1)
        window, = json.loads((ROOT / shard).read_bytes())["data_windows"]
        self.assertEqual((window["address"], window["size"], window["section"]),
                         (0x7c936d, 60, ".rodata"))
        self.assertEqual(ROOT / window["source"]["path"], PACKET / "owners.bin")
