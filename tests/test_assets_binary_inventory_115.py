import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-assets-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def totals(table):
    own = [r for r in table if r["decision"] == "assets"]
    count = lambda k: dict(sorted(collections.Counter(r[k] for r in own).items()))  # noqa: E731
    return {"functions": len(own), "bytes": sum(int(r["bytes"]) for r in own), "rule": count("rule"), "compare_state": count("compare_state")}


class AssetsBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if r["decision"] == "assets"]

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual(self.summary["owned_without_a_window"], [r["start"] for r in self.owned if r["compare_state"] == "none"])
        self.assertEqual({r["start"] for r in rows("open.tsv")},
                         {r["start"] for r in self.rows if r["decision"] in ("assets", "undecided") and r["compare_state"] not in ("raw-equal", "relocation-qualified")})

    def test_every_window_of_assets_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"].split("/")[0] == "assets"]
        self.assertEqual(len(mine), self.summary["registered_under_assets"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            stays = r["decision"] in ("assets", "undecided") or r["decision"] == "library" and "/" in r["owner_on_main"]
            self.assertTrue(stays or r["start"] in moved, r["start"])

    def test_measured_tables_add_up(self) -> None:
        unwind = rows("unwind.tsv")
        self.assertEqual([r["start"] for r in unwind], [r["start"] for r in self.owned])
        self.assertEqual(dict(sorted(collections.Counter(r["verdict"] for r in unwind).items())), self.measure["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            mine = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(len(mine), self.measure[section]["referenced_addresses"])
            self.assertEqual(sum(not r["window"] for r in mine), self.measure[section]["without"])
        called = [r for r in rows("calls.tsv") if r["how"] != "address"]
        self.assertEqual([r["target"] for r in called if r["compare_state"] == "none"], self.measure["call_targets"]["without_a_window"])

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "unmatched"), ("rule", "x")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if r["decision"] == "assets")[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)

    def test_hand_decision_needs_its_conditions(self) -> None:
        """A decision made by reading is refused when the call graph no longer shows what decisions.tsv states."""
        sys.path.insert(0, str(PKT))
        names = ("inventory", "features", "spec", "scan")
        old = {n: sys.modules.pop(n) for n in names if n in sys.modules}
        try:
            import inventory
            d = inventory.Decider.__new__(inventory.Decider)
            d.hand, d.owners, d.b = inventory.hand(), {}, None
            d.paths = lambda a: ("outside", {"CDepositAction2"}, set())
            self.assertEqual(d.decide(0x299D750)[0], "other:action-wire")
            d.paths = lambda a: ("outside", {"TokenInfo"}, set())
            with self.assertRaises(SystemExit):
                d.decide(0x299D750)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
