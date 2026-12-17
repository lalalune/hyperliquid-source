"""Controls for node #115 windows that reuse the body of a qualified window (issue #11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-partial-sibling-bodies"


class SiblingBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())

    def test_records(self):
        total = self.m["verify"](self.doc)
        self.assertEqual((total["windows"], total["bytes"], total["raw_equal_bytes"], total["distinct_bodies"]), (52, 9929, 8940, 32))
        row = next(r for r in self.doc["records"] if r["start"] == 0x254CE60)
        self.assertEqual((row["sibling_start"], row["literal_bytes"]), (0x462FC80, 752))

    def test_changed_records_are_rejected(self):
        def moved(r):
            r["relocations"][0]["offset"] += 1

        for edit in (moved, lambda r: r["relocations"].pop(), lambda r: r.update(end=r["end"] - 1),
                     lambda r: r.update(equal_destinations=r["equal_destinations"] + 1),
                     lambda r: r.update(source_offset=r["source_offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1)):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m["verify"](doc)

    def test_replaced_candidates_really_differed(self):
        self.assertTrue(all(r["replaced_differences"] > 0 for r in self.doc["records"]))
        self.assertTrue(all(r["source_body_sha256"] != r["replaced_source_body_sha256"] for r in self.doc["records"]))

    def test_labels_claim_no_type(self):
        rows = self.m["windows"](self.doc)
        for r in self.doc["records"]:
            self.assertIn("type not identified", rows[r["id"]]["label"])
            if r["function"] == "core::ptr::drop_in_place":
                self.assertEqual(rows[r["id"]]["dependency"], "rust-core")


if __name__ == "__main__":
    unittest.main()
