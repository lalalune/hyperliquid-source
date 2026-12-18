"""Owner evidence for six windows moved out of constants (issue 3909)."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-constants-window-owners"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))

spec = importlib.util.spec_from_file_location("re001_constants_window_owners_test", PACKET / "owners.py")
owners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owners)


@unittest.skipUnless(NODE.exists(), "node 115 binary required")
class ConstantsWindowOwners115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = owners.Node()
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_records_reproduce(self):
        self.assertEqual(json.dumps(owners.compute(self.node), indent=1) + "\n", (PACKET / "records.json").read_text())

    def test_oracle_kind(self):
        o = self.rec["oracle_kind"]
        readers = {a for p in o["name_pools"] for a in p["referenced_by"]}
        self.assertTrue(set(o["visitors"]) <= readers)
        for pool in o["name_pools"]:
            self.assertEqual(pool["names"], owners.NAMES)
        self.assertEqual(o["display_names"], sorted(owners.NAMES))
        self.assertEqual(o["source_paths_of_row_collector"], {"0x3db4e40": ["l1/src/clearinghouse/oracle/oracle_kind.rs"]})

    def test_base_helpers(self):
        rows = {r["start"]: r for r in self.rec["base_helpers"]}
        for r in rows.values():
            for side in ("before", "after"):
                self.assertTrue(all(p.startswith("base/src/") for p in r[side]["paths"]), r["start"])
        self.assertEqual(rows["0x154aa00"]["callers"], [{"fde": "0x51cf360", "paths": ["node/src/aux.rs"]}])
        self.assertEqual(rows["0x1568d80"]["pointer_cells"], {"0x64f01b0": ".data"})
        self.assertEqual(rows["0x1568d80"]["before"]["fdes_away"], 1)
        self.assertEqual(rows["0x1568d80"]["after"]["fdes_away"], 1)

    def test_registry_components(self):
        from byte_progress import load_registry
        by = {}
        for w in load_registry(ROOT)["windows"]:
            if w.get("target") == "node115":
                by.setdefault(w["start"], set()).add(w["component"])
        for va in owners.VISITORS:
            self.assertEqual(by[va], {"risk"}, hex(va))
        for va in owners.BASE_HELPERS:
            self.assertEqual(by[va], {"foundation"}, hex(va))

    def test_control_a_global_constants_reader_is_not_an_oracle_pool_reader(self):
        self.assertNotIn(0x14BE010, self.node.referrers(owners.POOLS[0]))
        self.assertEqual(self.node.string(0x63F8748), "Local")


if __name__ == "__main__":
    unittest.main()
