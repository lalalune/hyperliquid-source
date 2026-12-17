"""Rebuild the inner drop and check that shared poll witnesses earn no extra credit."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-inner-drop-115"


class InnerQueryDrop(unittest.TestCase):
    def test_rebuild_and_controls(self):
        log = subprocess.check_output(
            [sys.executable, PACKET / "verify.py", "--rebuild", "--self-test"], text=True)
        self.assertIn("PASS 1 raw-equal FDE, 1 B, no masks", log)
        self.assertEqual(log.count("rejected "), 7)
        self.assertIn("30-byte destructor rejected", log)

    def test_vtable_ownership(self):
        doc = json.loads((PACKET / "records.json").read_text())
        record, = doc["records"]
        users = record["users"]
        self.assertEqual(Counter(u["layout"][0] for u in users), {32: 15, 40: 3, 48: 23, 72: 1})
        self.assertEqual(len({u["symbol"] for u in users}), 27)
        self.assertEqual(len({u["poll"] for u in users}), 42)
        self.assertEqual(len(doc["excluded_vtables"]), 11)
        shared, = [u for u in users if len(u["xrefs"]) > 1]
        self.assertEqual(shared["vtable"], 0x6442BA0)
        self.assertEqual({x["lea"] for x in shared["xrefs"]}, {0x29780BD, 0x2A6A6BD})

    def test_raw_registry_entry(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-info-api.json").read_text())
        window, = [w for w in shard["windows"] if w["start"] == 0x29EC2E0]
        self.assertEqual(window["end"], 0x29EC2E1)
        self.assertEqual(window["source"]["body_sha256"], window["target_body_sha256"])
        self.assertIsNone(window["relocations"])
        self.assertEqual(ROOT / window["source"]["path"], PACKET / "bodies.bin")
