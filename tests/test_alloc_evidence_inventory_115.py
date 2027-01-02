import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-evidence-inventory"
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import inventory  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def rows():
    with (PACKET / "open.tsv").open() as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


class AllocEvidenceInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.snapshot = json.loads((PACKET / "snapshot.json").read_text(encoding='utf-8'))

    def test_location_census_is_a_property_of_the_target(self):
        locs = inventory.locations(self.data, inventory.sections(self.data))
        counts = {}
        for kind, _ in locs.values():
            counts[kind] = counts.get(kind, 0) + 1
        self.assertEqual(counts, self.snapshot["locations"])
        self.assertTrue(all(path.endswith(".rs") for _, path in locs.values()))

    def test_open_rows_are_unwind_ranges_and_add_up(self):
        ranges = set((r["start"], r["end"]) for r in fde_extents(self.data)[1] if r["section"] == ".text")
        found = rows()
        spans = [(int(r["start"], 16), int(r["end"], 16)) for r in found]
        self.assertEqual(len(spans), len(set(spans)))
        self.assertLessEqual(set(spans), ranges)
        for name, tier in self.snapshot["tiers"].items():
            here = [r for r in found if r["tier"] == name]
            self.assertEqual(len(here), tier["open"])
            self.assertEqual(sum(int(r["bytes"]) for r in here), tier["open_bytes"])
            self.assertEqual(sum(r["on_alloc_work_list"] == "yes" for r in here), tier["open_on_work_list"])
            self.assertEqual(sum(b["open"] for b in tier["by_size"]), tier["open"])
            self.assertEqual(sum(tier["registered_by_owner"].values()), tier["registered"])

    def test_tier_rules_hold_per_row(self):
        for r in rows():
            classes = set(r["location_classes"].split(",")) - set([""])
            if r["tier"] == "T1":
                self.assertEqual(classes, set(["alloc"]))
            elif r["tier"] == "T1b":
                self.assertIn("alloc", classes)
                self.assertLessEqual(classes, inventory.LIB)
            elif r["tier"] == "X":
                self.assertIn("alloc", classes)
                self.assertFalse(classes <= inventory.LIB)
            else:
                self.assertEqual(r["tier"], "T2")
                self.assertFalse(classes)
                self.assertGreater(int(r["direct_callers"]), 0)

    def test_log_holds_the_snapshot(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        start = log.index("{")
        end = log.index("\n}\n", start) + 2
        self.assertEqual(json.loads(log[start:end]), self.snapshot)


if __name__ == "__main__":
    unittest.main()
