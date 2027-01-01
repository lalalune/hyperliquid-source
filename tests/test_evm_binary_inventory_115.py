import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-evm-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == "evm" or (r["decision"] == "undecided" and r["owner_on_main"] == "evm")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


class EvmBinaryInventory115Test(unittest.TestCase):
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
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in sorted(PKT.iterdir()) if p.is_file()} - {"MANIFEST.sha256"})

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual(self.summary["owned_without_a_window"], [r["start"] for r in self.owned if r["compare_state"] == "none"])
        self.assertEqual({r["start"] for r in rows("open.tsv")},
                         {r["start"] for r in self.owned if r["compare_state"] not in ("raw-equal", "relocation-qualified")})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == "evm"]
        self.assertEqual(len(mine), self.summary["registered_under_evm"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if not counted(r):
                self.assertIn(r["start"], moved)
                self.assertTrue(r["paths"] != "evm" or r["rule"] in ("R1", "R2", "R3"), r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == "evm" for r in self.owned if r["strength"] == "weak"))
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = {r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer
            self.assertEqual(r["scope"] == "peer", bool(touches), r["start"])

    def test_open_functions_are_decided_by_evidence_of_their_own(self) -> None:
        """The open functions are not in the list because of the owner on main."""
        opened = {r["start"] for r in rows("open.tsv")}
        self.assertIn("0x29a6b90", opened)
        self.assertIn("0x38e1060", opened)
        for r in self.owned:
            if r["start"] in opened:
                self.assertEqual(r["decision"], "evm", r["start"])
                self.assertIn(r["strength"], ("strong", "probable"), r["start"])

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

    def test_open_relocation_fields_have_a_destination(self) -> None:
        fields, state = rows("fields.tsv"), {r["start"]: r["compare_state"] for r in self.owned}
        self.assertEqual({r["start"] for r in fields}, {a for a, s in state.items() if s == "relocation-qualified"})
        self.assertTrue(all(r["destination"] for r in fields))
        self.assertEqual(len(fields), self.measure["open_fields"]["fields"])
        self.assertEqual(sum(not r["covered_by"] for r in fields), self.measure["open_fields"]["destination_not_in_a_window"])

    def test_all_21_read_precompile_handlers_are_counted(self) -> None:
        """0x38e06a0 and 0x38e2e10 hold a Location of another component and were missing in the first version."""
        found = [r for r in self.owned if r["evidence"].startswith("read precompile handler")]
        self.assertEqual(len(found), 21)
        self.assertLessEqual({"0x38e06a0", "0x38e2e10"}, {r["start"] for r in found})

    def test_library_tag_does_not_hide_a_body_with_the_names_of_an_evm_type(self) -> None:
        """Writers, field visitors and Vec visitors that the second version left out, and five bodies that show library code."""
        inside = {r["start"] for r in self.owned if r["strength"] in ("strong", "probable")}
        self.assertLessEqual({"0x2334200", "0x44ef480", "0x2336d60", "0x2336270", "0x5b69bb0", "0x5b6c070", "0x22dc560", "0x268d460"}, inside)
        out = {"0x4325990", "0x5adf1e0", "0x29eed20", "0x38ec5b0", "0x38ec870"}
        self.assertFalse(out & {r["start"] for r in self.owned})
        self.assertLessEqual(out, {r["start"] for r in rows("moves.tsv")})

    def test_functions_counted_twice_stand_on_a_sign(self) -> None:
        by = {r["start"]: r for r in self.owned}
        for r in rows("contested.tsv"):
            self.assertIn(by[r["start"]]["strength"], ("strong", "probable"), r["start"])

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "none"), ("strength", "none")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if counted(r))[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)

    def test_operand_contents_are_those_of_counted_functions(self) -> None:
        import lzma

        doc = json.loads(lzma.decompress((PKT / "evidence.json.xz").read_bytes()))
        held = {hex(w["start"]) for w in doc["windows"]}
        self.assertEqual(held, {r["start"] for r in self.owned if r["compare_state"] not in ("none", "other-extent")})
        self.assertEqual(doc["target_sha256"], self.summary["target_sha256"])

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

    def test_hand_decision_needs_its_call_graph(self) -> None:
        """A decision made by reading is refused when the call graph no longer shows what decisions.tsv states."""
        sys.path.insert(0, str(PKT))
        names = ("inventory", "bodykeys", "features", "rules", "spec", "scan")
        old = {n: sys.modules.pop(n) for n in names if n in sys.modules}
        try:
            import inventory
            d = inventory.Decider.__new__(inventory.Decider)
            d.hand, d.owners = inventory.hand(), {}
            d.paths = lambda a: ("mixed", set())
            self.assertEqual(d.decide(0x433DC40)[0], "evm")
            d.paths = lambda a: ("outside", set())
            with self.assertRaises(SystemExit):
                d.decide(0x433DC40)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
