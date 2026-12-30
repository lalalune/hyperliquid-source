import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-binary-inventory"
ME = "dex-registry"
MATCHED = ("raw-equal", "relocation-qualified")


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == ME or (r["decision"] == "undecided" and r["owner_on_main"] == ME)


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


class DexRegistryBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. The --check modes of the packet decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.gate = json.loads((PKT / "gate.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'anchors.tsv', 'bodykeys.py', 'callees.tsv', 'calls.tsv', 'checks.py', 'counted-twice.tsv', 'data.tsv', 'decisions.tsv', 'features.py', 'fields.tsv', 'gate.json', 'gate.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'leads.tsv', 'library.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'notable.tsv', 'offline.log', 'open.tsv', 'operands.tsv', 'reuse.tsv', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'types_keys.py', 'undecided.tsv', 'unrecorded.tsv', 'unwind-open.tsv', 'unwind.tsv', 'weak.tsv'])

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual({r["start"] for r in rows("open.tsv")}, {r["start"] for r in self.owned if r["compare_state"] not in MATCHED})
        self.assertFalse({r["start"] for r in self.rows} & {r["start"] for r in rows("library.tsv")})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == ME]
        self.assertEqual(len(mine), self.summary["registered_under_dex_registry"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            self.assertTrue(counted(r) or r["start"] in moved, r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == ME for r in self.owned if r["strength"] == "weak"))
        self.assertTrue(all(r["strength"] in ("strong", "probable") for r in rows("moves.tsv")))

    def test_gate_rows_belong_to_counted_windows(self) -> None:
        own = {r["start"]: r for r in self.owned}
        kinds = collections.Counter()
        for r in rows("operands.tsv"):
            self.assertLess(int(r["field"][1:]), int(own[r["window"]]["bytes"]))
            kinds[r["class"]] += 1
        self.assertEqual(dict(sorted(kinds.items())), self.gate["operand_content"]["fields"])
        fields = rows("fields.tsv")
        self.assertEqual({r["window"] for r in fields}, {a for a, r in own.items() if r["compare_state"] == "relocation-qualified"})
        self.assertEqual(len(fields), self.gate["open_relocation_fields"]["fields"])
        self.assertTrue(all(r["destination"] for r in fields))
        self.assertEqual(sum(int(r["no_symbol_recorded"]) for r in rows("callees.tsv")), self.gate["fields_that_reach_code"]["no_symbol_recorded"])

    def test_undecided_functions_are_listed_and_not_counted(self) -> None:
        listed = rows("undecided.tsv")
        self.assertEqual({r["start"] for r in listed}, {r["start"] for r in self.rows if r["decision"] == "undecided" and not counted(r)})
        self.assertEqual(self.gate["undecided"]["functions"], len(listed))
        self.assertEqual(self.gate["undecided"]["counted_by_no_inventory"]["functions"], sum(not r["counted_by"] for r in listed))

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

    def test_corrections_of_the_review(self) -> None:
        by = {r["start"]: r for r in self.rows}
        self.assertTrue(counted(by["0x2703230"]))
        self.assertEqual(by["0x2703230"]["compare_state"], "other-extent")
        self.assertNotIn("0x2703230", {r["window"] for r in rows("operands.tsv")})
        for a in ("0x2b963d0", "0x2b96b70", "0x4449ec0", "0x546db90"):
            self.assertEqual((by[a]["decision"], by[a]["strength"]), (ME, "probable"), a)
        for a in ("0x5ab9560", "0x5b798d0", "0x231d880", "0x3c48b40", "0x2a83ae0", "0x2a88650"):
            self.assertFalse(counted(by[a]), a)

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
            d.paths = lambda a: (ME, set())
            self.assertEqual(d.decide(0x2BC44A0)[0], ME)
            d.paths = lambda a: ("mixed", set())
            with self.assertRaises(SystemExit):
                d.decide(0x2BC44A0)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
