import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-inventory-v2"
spec = importlib.util.spec_from_file_location("abci_inventory_v2", PACKET / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def lfs_ready():
    head = build.OWNERS.read_bytes()[:40] if build.OWNERS.is_file() else b""
    return head[:2] == b"\x1f\x8b"


class InventoryTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = build.read_tsv(PACKET / "inventory.tsv")
        cls.dropped = build.read_tsv(PACKET / "dropped.tsv")
        cls.summary = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))

    def test_summary_matches_tables(self):
        self.assertEqual(build.summary(self.rows, self.dropped), self.summary)
        self.assertEqual(self.summary["inventory"], {"functions": 2639, "bytes": 1383248})
        self.assertEqual(self.summary["uncompared"], {"functions": 273, "bytes": 411279})

    def test_rows_are_disjoint_and_sorted(self):
        spans = [(int(r[0], 16), int(r[1], 16)) for r in self.rows]
        self.assertEqual(spans, sorted(spans))
        for (a, b), (c, _) in zip(spans, spans[1:]):
            self.assertLessEqual(b, c)
        for (a, b), r in zip(spans, self.rows):
            self.assertEqual(b - a, int(r[2]))

    def test_every_row_has_a_reason(self):
        for r in self.rows:
            self.assertIn(r[3], ("owner+registry", "owner", "registry"))
            if r[3] == "registry":
                self.assertEqual(r[6], "abci")
            else:
                self.assertIn(r[4], ("proved", "lead"))

    def test_dropped_rows_are_not_abci(self):
        for r in self.dropped:
            self.assertNotEqual(r[3], "component:abci")


@unittest.skipUnless(lfs_ready(), "owners.tsv.gz is an LFS pointer; run git lfs pull")
class InventoryBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.own = build.owners()
        cls.old = build.old_inventory()

    def test_owner_rows_are_all_present(self):
        rows = build.read_tsv(PACKET / "inventory.tsv")
        starts = {int(r[0], 16) for r in rows}
        want = {va for va, o in self.own.items() if o[5] == "component:abci"}
        self.assertEqual(want - starts, set())

    def test_changed_owner_moves_a_row(self):
        va = next(v for v, o in sorted(self.own.items()) if o[5] == "component:abci")
        own = dict(self.own)
        own[va] = own[va][:5] + ["component:exchange"] + own[va][6:]
        rows, _ = build.build(own, {}, self.old)
        self.assertNotIn(hex(va), {r[0] for r in rows})


if __name__ == "__main__":
    unittest.main()
