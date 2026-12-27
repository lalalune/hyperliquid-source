"""RE-001 #11362: owner decisions for the open functions that two or three component lists count."""
import csv
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11362-double-listed-owners"
ITEMS = ROOT / "research/work-items"
LISTS = {
    "exchange": ("RE-010-i3919-exchange-owned-inventory/inventory.tsv", lambda r: r["state"].startswith("owned")),
    "orderbook": ("RE-006-i3915-orderbook-function-inventory/inventory.tsv", lambda r: True),
    "action-dispatch": ("RE-010-node115-action-dispatch-function-inventory/inventory.tsv", lambda r: r["set"] != "library"),
    "evm": ("RE-011-i3918-evm-function-inventory-115/inventory.tsv", lambda r: r["set"] != "library"),
    "abci": ("RE-009-node115-abci-function-inventory/inventory.tsv", lambda r: r["set"] != "library"),
    "node-runtime": ("RE-012-node115-node-runtime-function-inventory/inventory.tsv", lambda r: r["set"] != "library"),
    "l1-shared": ("RE-001-node115-l1-shared-binary-inventory/inventory.tsv", lambda r: r["decision"] in ("l1-shared", "owned", "yes")),
    "staking": ("RE-001-node115-staking-binary-inventory/inventory.tsv", lambda r: r["decision"] == "staking"),
}


def table(path):
    with open(path) as f:
        return list(csv.DictReader((line for line in f if not line.startswith("#")), delimiter="\t"))


class DoubleListedOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = table(PACKET / "decisions.tsv")
        cls.analysis = json.loads((PACKET / "analysis.json").read_text())

    def test_every_decision_was_reviewed(self):
        verdicts = {v["start"]: v for g in self.analysis["ver"] for v in g["verdicts"]}
        decided = {d["start"] for g in self.analysis["dec"] for d in g["decisions"]}
        self.assertEqual({r["start"] for r in self.rows}, decided)
        self.assertEqual(len(self.rows), 22)
        for r in self.rows:
            v = verdicts[r["start"]]
            self.assertEqual((r["owner"], r["confidence"], r["verdict"]), (v["corrected_owner"], v["corrected_confidence"], v["verdict"]))
            self.assertTrue(v["checked"], r["start"])
            if r["owner"] == "undecided":
                self.assertEqual(r["drop_from"], "")

    def test_extents_are_the_index_extents(self):
        index = {}
        for line in (ROOT / "work/index/node-115-fde.tsv").read_text().splitlines() if (ROOT / "work/index/node-115-fde.tsv").exists() else []:
            parts = line.split("\t")
            if parts[0].startswith("0x"):
                index[int(parts[0], 16)] = int(parts[1], 16)
        if not index:
            self.skipTest("work/index/node-115-fde.tsv not built (make index)")
        for r in self.rows:
            start = int(r["start"], 16)
            self.assertEqual(index[start], int(r["end"], 16), r["start"])
            self.assertEqual(int(r["bytes"]), int(r["end"], 16) - start)

    def test_drops_name_lists_that_counted_it(self):
        """At e558ef9e57 every list in drop_from counted the function, and the owner's list did when it is one of them."""
        for r in self.rows:
            on = set(r["lists"].split(","))
            drops = set(filter(None, r["drop_from"].split(",")))
            self.assertLessEqual(drops, on, r["start"])
            self.assertNotIn(r["owner"], drops, r["start"])
            if r["owner"] in LISTS and r["owner"] != "undecided":
                self.assertIn(r["owner"], on, r["start"])
            self.assertTrue(r["move_registered_row"] in ("", r["owner"]), r["start"])
            self.assertEqual(bool(r["move_registered_row"]), r["registered"] == "foundation", r["start"])

    def test_no_local_paths(self):
        for name in ("README.md", "decisions.tsv", "analysis.json"):
            text = (PACKET / name).read_text()
            for token in ("/Users/", "/private/", "/tmp/", "/home/"):
                self.assertNotIn(token, text, name)


if __name__ == "__main__":
    unittest.main()
