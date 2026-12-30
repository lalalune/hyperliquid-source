import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-risk-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == "risk" or (r["decision"] == "undecided" and r["owner_on_main"] == "risk")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


class RiskBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-risk-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'anchors.tsv', 'audit/audit.py', 'audit/by_source.tsv', 'audit/components.txt', 'audit/counts.json', 'audit/evidence.json.xz', 'audit/findings.tsv.xz', 'audit/lib.py', 'audit/node.py', 'audit/notable.tsv', 'audit/origin.py', 'audit/records.py', 'audit/reuse.py', 'audit/reuse.tsv', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'fields.json', 'fields.py', 'fields.tsv', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'receivers.tsv', 'relocations.json.xz', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'unwind.tsv', 'weak.tsv'])
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.relative_to(PKT).as_posix() for p in PKT.rglob("*") if p.is_file() and "__pycache__" not in p.parts} - {"MANIFEST.sha256"})

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual(self.summary["owned_without_a_window"], [r["start"] for r in self.owned if r["compare_state"] == "none"])
        self.assertEqual({r["start"] for r in rows("open.tsv")},
                         {r["start"] for r in self.owned if r["compare_state"] not in ("raw-equal", "relocation-qualified")})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == "risk"]
        self.assertEqual(len(mine), self.summary["registered_under_risk"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if not counted(r):
                self.assertIn(r["start"], moved)
                self.assertTrue(r["paths"] != "risk" or r["rule"] in ("R1", "R2", "R3"), r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == "risk" for r in self.owned if r["strength"] == "weak"))
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = {r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer
            self.assertEqual(r["scope"] == "peer", bool(touches), r["start"])

    def test_function_without_a_window_is_decided_by_evidence_of_its_own(self) -> None:
        for r in self.owned:
            if r["compare_state"] == "none":
                self.assertEqual((r["decision"], r["owner_on_main"]), ("risk", ""), r["start"])
                self.assertIn(r["strength"], ("strong", "probable"), r["start"])

    def test_writers_of_action_wire_types_are_not_counted(self) -> None:
        """A body that writes the whole field set of a type goes to the owner of the type, not to the label on main."""
        by, away, here = {r["start"]: r for r in self.rows}, 0, 0
        for r in rows("decisions.tsv"):
            for a in r["starts"].split():
                self.assertEqual((by[a]["decision"], by[a]["rule"], by[a]["strength"]), (r["decision"], r["rule"], r["strength"]), a)
                away += r["decision"] == "other:action-wire" and not counted(by[a])
                here += r["decision"] == "risk" and counted(by[a])
        self.assertEqual((away, here), (26, 24))

    def test_receivers_are_counted_as_probable(self) -> None:
        by = {r["start"]: r for r in self.owned}
        listed = rows("receivers.tsv")
        self.assertEqual(len({r["function"] for r in listed}), len(listed))
        for r in listed:
            self.assertIn(r["type"], ("Clearinghouse", "SpotClearinghouse"))
            self.assertEqual((by[r["function"]]["rule"], by[r["function"]]["strength"]), ("R4", "probable"), r["function"])

    def test_open_fields_add_up(self) -> None:
        fields, totals_ = rows("fields.tsv"), json.loads((PKT / "fields.json").read_text())
        own = {r["start"] for r in self.owned}
        self.assertLessEqual({r["start"] for r in fields}, own)
        self.assertEqual(sum(r["state"] == "open" for r in fields), totals_.get("open", 0))
        qualified = {r["start"] for r in self.owned if r["compare_state"] == "relocation-qualified"}
        self.assertLessEqual(qualified, {r["start"] for r in fields if r["state"] == "open"} | {r["start"] for r in rows("open.tsv")})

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
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "none"), ("strength", "none")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if counted(r))[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)

    def test_hand_decision_needs_its_call_graph(self) -> None:
        """A decision made by reading is refused when the call graph no longer shows what decisions.tsv states."""
        sys.path.insert(0, str(PKT))
        names = ("inventory", "bodykeys", "features", "rules", "spec", "scan")
        old = {n: sys.modules.pop(n) for n in names if n in sys.modules}
        try:
            import inventory
            d = inventory.Decider.__new__(inventory.Decider)
            d.hand, d.owners, d.ruled = inventory.hand(), {}, {}
            d.paths = lambda a: ("outside", set())
            self.assertEqual(d.decide(0x3C13960)[0], "other:exchange")
            d.paths = lambda a: ("risk", set())
            with self.assertRaises(SystemExit):
                d.decide(0x3C13960)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
