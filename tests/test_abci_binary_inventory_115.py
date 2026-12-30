import collections
import csv
import hashlib
import json
import unittest
from pathlib import Path

PKT = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-binary-inventory"
ME = "abci"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def counted(r):
    return r["decision"] == ME or (r["decision"] == "undecided" and r["owner_on_main"] == ME)


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    by = lambda k: dict(sorted(collections.Counter(r[k] or "none" for r in own).items()))  # noqa: E731
    return {**part(own), "states": by("compare_state"), "rules": by("rule"),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")}}


class AbciBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'leads.tsv', 'light.py', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'rebuild.py', 'scan.py', 'summary.json', 'undecided.tsv', 'unwind.tsv', 'weak.tsv'])
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        matched = ("raw-equal", "relocation-qualified")
        self.assertEqual({r["start"] for r in rows("open.tsv")}, {r["start"] for r in self.owned if r["compare_state"] not in matched})

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == ME for r in self.owned if r["strength"] == "weak"))
        self.assertTrue(all(r["strength"] in ("strong", "probable") for r in rows("moves.tsv")))

    def test_every_registered_window_is_decided(self) -> None:
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in self.rows:
            self.assertTrue(r["evidence"], r["start"])
            if r["owner_on_main"] == ME and not counted(r):
                self.assertIn(r["start"], moved, r["start"])

    def test_the_tree_is_probable_and_never_strong(self) -> None:
        for r in self.owned:
            if r["rule"] in ("A1", "A2", "A3"):
                self.assertEqual(r["strength"], "probable", r["start"])
            if r["rule"] == "A2":
                self.assertIn(r["kind"], ("visitor", "constructor"), r["start"])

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
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "x"), ("strength", "x"), ("rule", "x")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if counted(r))[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)


if __name__ == "__main__":
    unittest.main()
