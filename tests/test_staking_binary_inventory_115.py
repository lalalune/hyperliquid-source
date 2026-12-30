import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-staking-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == "staking" or (r["decision"] == "undecided" and r["owner_on_main"] == "staking")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


class StakingBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_a_single_letter_piece_at_offset_zero_covers_the_first_letter(self) -> None:
        sys.path.insert(0, str(PKT))
        import bodykeys

        self.assertTrue(bodykeys.covered("ab", {(0, "a"), (1, "b")}))
        self.assertTrue(bodykeys.covered("a", {(0, "a")}))
        self.assertTrue(bodykeys.covered("ab", {(0, "a"), (-1, "b")}))
        self.assertFalse(bodykeys.covered("ab", {(0, "b"), (1, "b")}))
        self.assertFalse(bodykeys.covered("ab", {(2, "b"), (0, "a")}))

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-staking-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'anchors.tsv', 'bodykeys.py', 'calls.tsv', 'checks.py', 'conflicts.json', 'conflicts.py', 'conflicts.tsv', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moved.tsv', 'moves.tsv', 'offline.log', 'open.tsv', 'operands.json', 'operands.py', 'operands.tsv', 'rules.py', 'scan.py', 'short-keys.tsv', 'short_keys.py', 'spec.py', 'staking_moves.py', 'summary.json', 'unwind.tsv', 'weak-state.tsv', 'weak.tsv'])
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
        mine = [r for r in self.rows if r["owner_on_main"] == "staking"]
        self.assertEqual(len(mine), self.summary["registered_under_staking"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if not counted(r):
                self.assertIn(r["start"], moved)
                self.assertTrue(r["paths"] != "staking" or r["rule"] in ("R1", "R2", "R3", "R4"), r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == "staking" for r in self.owned if r["strength"] == "weak"))
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = {r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer
            self.assertEqual(r["scope"] == "peer", bool(touches), r["start"])

    def test_every_owned_function_has_a_window(self) -> None:
        self.assertEqual(rows("open.tsv"), [])
        self.assertEqual({r["compare_state"] for r in self.owned}, {"raw-equal", "relocation-qualified"})
        self.assertEqual(self.summary["owned_without_a_window"], [])

    def test_unwind_evidence_is_in_the_repository(self) -> None:
        """An unwind verdict once cited a sweep that was only in a local checkout."""
        table = {}
        for r in rows("unwind.tsv"):
            self.assertIn(r["verdict"], ("equal", "padding"), r["start"])
            path = ROOT / "research/work-items" / r["evidence"]
            if path not in table:
                self.assertTrue(path.is_file(), r["evidence"])
                table[path] = path.read_text()
            if path.name == "results.tsv" and "sweep-staking-l" in r["evidence"]:
                self.assertIn(r["start"], table[path])

    def test_operand_totals_add_up(self) -> None:
        mine, total = rows("operands.tsv"), json.loads((PKT / "operands.json").read_text())
        self.assertEqual([(r["start"], r["compare_state"]) for r in mine], [(r["start"], r["compare_state"]) for r in self.owned])
        kinds = ("equal", "path_or_line", "differs", "never_compiled", "not_recorded")
        for r in mine:
            self.assertEqual(int(r["data_operands"]), sum(int(r[k]) for k in kinds), r["start"])
        for state in ("raw-equal", "relocation-qualified"):
            part = [r for r in mine if r["compare_state"] == state]
            self.assertEqual(total[state]["functions"], len(part))
            for k in kinds:
                self.assertEqual(total[state][k], {"operands": sum(int(r[k]) for r in part), "functions": sum(r[k] != "0" for r in part)}, k)
        self.assertEqual(sum(total["not_recorded_by_first_packet"].values()), sum(int(r["not_recorded"]) for r in mine))

    def test_moved_windows_are_logged(self) -> None:
        """Each owner move of this packet stands in moved-windows.tsv, with the owner before and after."""
        path = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"
        with path.open() as f:
            logged = {(r["start_va"], r["window_id"], *("/".join(filter(None, (r[k + "_component"], r[k + "_dependency"]))) for k in ("old", "new")))
                      for r in csv.DictReader(f, delimiter="\t")}
        moved = rows("moved.tsv")
        self.assertEqual(len(moved), 44)
        table = {r["start"]: r for r in self.rows}
        for r in moved:
            self.assertIn((r["start"], r["window_id"], r["old_owner"], r["new_owner"]), logged)
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            self.assertEqual(r["new_owner"] == "staking", counted(table[r["start"]]), r["start"])
        self.assertFalse({r["start"] for r in moved} & {r["start"] for r in rows("moves.tsv")})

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

    def test_one_fixstr_header_introduces_one_written_key(self) -> None:
        """A 0xa1 header is a one-character MessagePack string: it cannot also introduce later letter stores."""
        import types

        sys.path.insert(0, str(PKT))
        old_modules = {n: sys.modules.pop(n) for n in ("bodykeys", "capstone", "capstone.x86") if n in sys.modules}
        try:
            import bodykeys

            x86 = types.SimpleNamespace(X86_INS_MOV=1, X86_INS_PUSH=2, X86_INS_LEA=3,
                                        X86_OP_MEM=4, X86_OP_IMM=5, X86_OP_REG=6, X86_REG_RIP=7)
            sys.modules["capstone"] = types.SimpleNamespace(x86=x86)
            sys.modules["capstone.x86"] = x86

            def store(byte):
                mem = types.SimpleNamespace(type=x86.X86_OP_MEM, size=1)
                imm = types.SimpleNamespace(type=x86.X86_OP_IMM, imm=byte)
                return types.SimpleNamespace(id=x86.X86_INS_MOV, operands=[mem, imm])

            for stored, want in (([0xA1, ord("n"), ord("s"), ord("x")], {"n"}),
                                 ([0xA1, ord("n"), 0xA1, ord("s")], {"n", "s"}),
                                 ([0xA1, 0xA1, ord("n"), ord("s")], {"n", "s"}),
                                 ([0xA1, ord("1"), ord("n")], set()),
                                 ([0xA1, 0x00, ord("n")], set())):
                bodykeys.decode = lambda b, a, stored=stored: [store(byte) for byte in stored]
                self.assertEqual(bodykeys.written(None, 0), want, stored)
        finally:
            sys.path.remove(str(PKT))
            for n in ("bodykeys", "capstone", "capstone.x86"):
                sys.modules.pop(n, None)
            sys.modules.update(old_modules)

    def test_every_cited_packet_exists(self) -> None:
        """Seven rows once cited an inventory under a number that no packet has. label_on_main is a shortened copy of the registry label and is left out."""
        import re

        items, cite = ROOT / "research/work-items", re.compile(r"\bRE-\d{3}-[\w-]*\w")
        texts = [r["evidence"] for r in self.rows] + [(PKT / n).read_text() for n in ("README.md", "decisions.tsv", "anchors.tsv", "keys.tsv", "differences.tsv", "conflicts.tsv", "weak-state.tsv")]
        found = {x for t in texts for x in cite.findall(t)}
        self.assertGreater(len(found), 30)
        self.assertEqual([x for x in sorted(found) if not (items / x).is_dir()], [])
        self.assertFalse((items / "RE-001-node115-action-dispatch-binary-inventory").is_dir())
        by = {r["start"]: r["evidence"] for r in self.rows}
        for a in ("0x2830710", "0x5434da0", "0x54358a0", "0x2a1dd50", "0x4fb7b60", "0x4fb8990", "0x5866cb0"):
            self.assertIn("RE-010-node115-action-dispatch-binary-inventory", by[a])

    def test_names_that_stand_only_in_callees_are_not_strong(self) -> None:
        by = {r["start"]: r for r in self.rows}
        for a in "0x241ddb0 0x3c33150 0x23c1930 0x23c1bc0 0x3bd70a0 0x3bd7330 0x4d69e90 0x23c1d60 0x3bd74d0 0x4d69c50 0x241c5b0 0x3c31740 0x1e9aec0 0x2c7cd20".split():
            self.assertEqual((by[a]["decision"], by[a]["strength"]), ("staking", "probable"), a)
        for a in "0x183d900 0x2fc4660 0x48159e0 0x1833a90 0x2fb9d30 0x480bcc0".split():
            self.assertEqual((by[a]["decision"], by[a]["strength"], counted(by[a])), ("undecided", "weak", False), a)

    def test_disagreements_and_weak_rows_are_listed(self) -> None:
        mine, table = {r["start"]: r for r in self.owned}, rows("conflicts.tsv")
        self.assertTrue(table)
        for r in table:
            self.assertEqual((r["decision_here"], r["strength_here"], r["bytes"]), tuple(mine[r["start"]][k] for k in ("decision", "strength", "bytes")), r["start"])
            self.assertNotIn(r["decision_there"], ("staking", "other:staking"))
        state = {r["start"]: r["compare_state"] for r in rows("weak-state.tsv")}
        self.assertEqual(state, {r["start"]: r["compare_state"] for r in self.owned if r["strength"] == "weak"})

    def test_short_key_sets_are_searched_in_the_whole_binary(self) -> None:
        table = rows("short-keys.tsv")
        listed = {a for r in rows("keys.tsv") if r["type"] in {x["type"] for x in table} and r["how"] in ("written", "packed") for a in r["starts"].split()}
        self.assertEqual({r["start"] for r in table if r["listed_in_keys.tsv"] == "yes"}, listed)
        by = {r["start"]: r for r in self.rows}
        self.assertEqual({by[a]["strength"] for a in listed}, {"probable"})

    def test_hand_decision_needs_its_call_graph(self) -> None:
        """A decision made by reading is refused when the call graph no longer shows what decisions.tsv states."""
        sys.path.insert(0, str(PKT))
        names = ("inventory", "bodykeys", "features", "rules", "spec", "scan")
        old = {n: sys.modules.pop(n) for n in names if n in sys.modules}
        try:
            import inventory
            d = inventory.Decider.__new__(inventory.Decider)
            d.hand, d.owners = inventory.hand(), {}
            d.paths = lambda a: ("staking", set())
            self.assertEqual(d.decide(0x3C322C0)[0], "staking")
            d.paths = lambda a: ("mixed", set())
            with self.assertRaises(SystemExit):
                d.decide(0x3C322C0)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
