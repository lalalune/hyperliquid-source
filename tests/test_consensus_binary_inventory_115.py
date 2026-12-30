import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-consensus-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == "consensus" or (r["decision"] == "undecided" and r["owner_on_main"] == "consensus")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


class ConsensusBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'anchors.tsv', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'earlier.tsv', 'features.py', 'gate.json', 'gate.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'operands.tsv', 'reuse.tsv', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'unwind-open.tsv', 'unwind.tsv', 'weak.tsv'])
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
                         {r["start"] for r in self.owned if r["compare_state"] not in ("raw-equal", "relocation-qualified")})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == "consensus"]
        self.assertEqual(len(mine), self.summary["registered_under_consensus"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if not counted(r):
                self.assertIn(r["start"], moved)
                self.assertTrue(r["paths"] != "consensus" or r["rule"] in ("R1", "R2", "R3"), r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == "consensus" for r in self.owned if r["strength"] == "weak"))
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = {r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer
            self.assertEqual(r["scope"] == "peer", bool(touches), r["start"])

    def test_function_without_a_window_is_an_owned_function(self) -> None:
        """The open functions are decided by evidence of their own or by a hand decision, not by the owner on main. One of them has only a source of
        another extent (0x25fbb90): it is not a match."""
        for r in self.owned:
            if r["compare_state"] == "none":
                self.assertEqual((r["decision"], r["owner_on_main"]), ("consensus", ""), r["start"])
                self.assertIn(r["strength"], ("strong", "probable"), r["start"])
        self.assertIn("0x25fbb90", {r["start"] for r in rows("open.tsv")})

    def test_gate_rows_belong_to_owned_functions(self) -> None:
        own = {r["start"]: r for r in self.owned}
        kinds = collections.Counter()
        for r in rows("operands.tsv"):
            self.assertIn(r["window"], own, r)
            self.assertLess(int(r["field"][1:]), int(own[r["window"]]["bytes"]))
            kinds[r["class"]] += 1
        self.assertEqual(dict(sorted(kinds.items())), json.loads((PKT / "gate.json").read_text())["operand_content"]["fields"])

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
            d.hand, d.owners = inventory.hand(), {}
            d.paths = lambda a: ("consensus", set())
            self.assertEqual(d.decide(0x2E20050)[0], "consensus")
            d.paths = lambda a: ("mixed", set())
            with self.assertRaises(SystemExit):
                d.decide(0x2E20050)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
