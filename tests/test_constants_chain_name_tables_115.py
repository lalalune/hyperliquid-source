"""Chain Debug name tables read by the three constants Debug windows (issue 3909, data)."""

from __future__ import annotations

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-chain-name-tables-data"
NODE = ROOT / "artifacts/node/115/hl-node"

spec = importlib.util.spec_from_file_location("re015_chain_name_tables_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class ChainNameTablesRecords(unittest.TestCase):
    def setUp(self):
        self.rec = json.loads((PACKET / "records.json").read_text())

    def test_recorded_result(self):
        self.assertTrue(self.rec["ok"])
        self.assertEqual([r["reader"] for r in self.rec["comparison"]], ["0x564d360", "0x57d15b0", "0x14c2880"])
        self.assertEqual({n["length_table"] for n in self.rec["node"]}, {"0x458700"})
        self.assertEqual([n["pointer_table"] for n in self.rec["node"]], ["0x64ab968", "0x64b1120", "0x63fa528"])
        self.assertEqual([s["text"] for s in self.rec["harness"]["tables"]["slots"]], verify.NAMES)

    def test_compare_rejects_changed_length(self):
        n = copy.deepcopy(self.rec["node"][0])
        h = self.rec["harness"]["tables"]
        self.assertEqual(verify.compare(n, h)["length_raw_equal"], 32)
        n["length_bytes"] = "06" + n["length_bytes"][2:]
        self.assertEqual(verify.compare(n, h)["length_raw_equal"], 31)

    def test_compare_rejects_changed_text(self):
        n = copy.deepcopy(self.rec["node"][1])
        n["slots"][3]["text"] = "Mainnex"
        self.assertEqual(verify.compare(n, self.rec["harness"]["tables"])["relocated_slots_equal"], 3)


@unittest.skipUnless(NODE.exists(), "node 115 binary required")
class ChainNameTablesNode(unittest.TestCase):
    def test_node_side_reproduces(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(verify.node_side(), rec["node"])


if __name__ == "__main__":
    unittest.main()
