import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counted(r):
    return r["decision"] == "vaults" or (r["decision"] == "undecided" and r["owner_on_main"] == "vaults")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": dict(sorted(collections.Counter(r["compare_state"] for r in own).items())),
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")},
            "undecided_among_them": [r["start"] for r in own if r["decision"] == "undecided"]}


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class VaultsBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py --check` and `measure.py --check` decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self):
        entries = manifest_entries((PKT / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PKT).as_posix() for p in PKT.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual(self.summary["owned_without_a_window"], [r["start"] for r in self.owned if r["compare_state"] == "none"])
        self.assertEqual({r["start"] for r in rows("open.tsv")},
                         {r["start"] for r in self.owned if r["compare_state"] not in ("raw-equal", "relocation-qualified")})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == "vaults"]
        self.assertEqual(len(mine), self.summary["registered_under_vaults"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if not counted(r):
                self.assertIn(r["start"], moved)
                self.assertTrue(r["paths"] != "vaults" or r["rule"] in ("R2", "R3"), r["start"])

    def test_a_weak_row_changes_no_owner(self) -> None:
        weak = {r["start"] for r in self.owned if r["strength"] == "weak"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertEqual({r["start"] for r in self.owned if r["decision"] == "undecided"}, weak)
        self.assertTrue(all(r["owner_on_main"] == "vaults" for r in self.owned if r["strength"] == "weak"))
        peer = {"action-wire", "bridge", "fees", "transport"}
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            touches = {r["owner_on_main"].split("/")[0], r["proposed"].split("/")[0]} & peer
            self.assertEqual(r["scope"] == "peer", bool(touches), r["start"])

    def test_moved_windows_are_logged(self) -> None:
        """Each owner move of this packet stands in moved-windows.tsv, with the owner before and after."""
        path = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"
        with path.open() as f:
            logged = {}
            for r in csv.DictReader(f, delimiter="\t"):
                key = (r["start_va"], r["window_id"])
                pair = tuple("/".join(filter(None, (r[k + "_component"], r[k + "_dependency"]))) for k in ("old", "new"))
                logged.setdefault(key, []).append(pair)
        moved = rows("moved.tsv")
        self.assertTrue(moved)
        # The registry logs each transition, while moved.tsv restores the
        # owner before this inventory. Five earlier moves were superseded.
        path = PKT.parent / "RE-001-i3925-vaults-library-boundaries/superseded.tsv"
        with path.open() as f:
            prior = {(r["start"], r["window_id"]): r for r in csv.DictReader(f, delimiter="\t")}
        self.assertEqual(len(prior), 5)
        library = "foundation/vendored-crates"
        net = {(r["start"], r["window_id"]): (r["old_owner"], r["new_owner"]) for r in moved}
        for key, r in prior.items():
            self.assertEqual(logged[key], [(r["old_owner"], "vaults"), ("vaults", library)])
            if r["old_owner"] == library:
                self.assertNotIn(key, net)
            else:
                self.assertEqual(net[key], (r["old_owner"], library))
        for key, (old, new) in net.items():
            if key not in prior:
                self.assertIn((old, new), logged[key])
                self.assertNotIn((new, old), logged[key])
        self.assertEqual({r["start"] for r in moved} & {r["start"] for r in rows("moves.tsv")}, set())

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
            self.assertEqual(d.decide(0x2861470)[0], "vaults")
            d.paths = lambda a: ("vaults", set())
            with self.assertRaises(SystemExit):
                d.decide(0x2861470)
        finally:
            sys.path.remove(str(PKT))
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
