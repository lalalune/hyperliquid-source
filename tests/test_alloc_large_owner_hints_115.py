import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-large-owner-hints"
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import hints  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def rows():
    with (PACKET / "hints.tsv").open() as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


class AllocLargeOwnerHints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))

    def test_rows_are_distinct_unwind_ranges_over_the_threshold(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ranges = set((r["start"], r["end"]) for r in fde_extents(data)[1] if r["section"] == ".text")
        spans = [(int(r["start"], 16), int(r["end"], 16)) for r in rows()]
        self.assertEqual(len(spans), len(set(spans)))
        self.assertLessEqual(set(spans), ranges)
        for (s, e), r in zip(spans, rows()):
            self.assertEqual(e - s, int(r["bytes"]))
            self.assertGreaterEqual(e - s, self.summary["min_bytes"])
            self.assertLessEqual(set(r["location_classes"].split(",")), hints.I.LIB)

    def test_class_rule_holds_per_row(self):
        for r in rows():
            prof = dict(kv.split("=") for kv in r["callee_owners"].split(";") if kv)
            n = sum(int(v) for v in prof.values())
            self.assertEqual(n, int(r["callees"]))
            nonlib = {k: int(v) for k, v in prof.items() if k != "open" and k not in hints.LIBDEP}
            if r["class"] == "calls-non-library":
                self.assertTrue(nonlib)
                self.assertEqual(nonlib[r["owner_hint"]], max(nonlib.values()))
            else:
                self.assertFalse(nonlib)
                self.assertEqual(r["owner_hint"], "")
                self.assertEqual(r["class"] == "library-shaped", n <= 2)

    def test_summary_adds_up(self):
        found = rows()
        for k, v in self.summary["open"].items():
            here = [r for r in found if r["class"] == k]
            self.assertEqual(len(here), v["functions"])
            self.assertEqual(sum(int(r["bytes"]) for r in here), v["bytes"])
        self.assertEqual(sum(self.summary["open_hints"].values()), self.summary["open"]["calls-non-library"]["functions"])

    def test_log_holds_the_summary(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        start = log.index("{")
        end = log.index("\n}\n", start) + 2
        self.assertEqual(json.loads(log[start:end]), self.summary)


if __name__ == "__main__":
    unittest.main()
