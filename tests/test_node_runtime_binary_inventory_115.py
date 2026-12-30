import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-node115-node-runtime-binary-inventory"
MODULES = ("facts", "node_runtime_inventory")


def rows(name):
    with (PKT / name).open(newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def counted(r):
    return r["decision"] == "node-runtime" or (r["decision"] == "undecided" and r["owner_on_main"] == "node-runtime")


def totals(table):
    own = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    return {**part(own), "states": {k: part([r for r in own if r["compare_state"] == k]) for k in sorted({r["compare_state"] for r in own})},
            "strength": {k: part([r for r in own if r["strength"] == k]) for k in ("strong", "probable", "weak")}}


class NodeRuntimeBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. The --check modes of the packet decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if counted(r)]

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'calls.tsv', 'data.tsv', 'decisions.tsv', 'facts.py', 'fields.tsv', 'inventory.tsv', 'measure.json', 'moves.tsv', 'node_runtime_checks.py', 'node_runtime_inventory.py', 'node_runtime_measure.py', 'node_runtime_operands.py', 'offline.log', 'open.tsv', 'operands-counts.json', 'operands-evidence.json.xz', 'operands.tsv', 'reuse.tsv', 'summary.json', 'undecided.tsv', 'unwind.tsv', 'weak.tsv'])

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        self.assertEqual({r["start"] for r in rows("open.tsv")}, {r["start"] for r in self.owned if r["compare_state"] != "raw-equal"})
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, {r["start"] for r in self.owned if r["strength"] == "weak"})

    def test_a_weak_row_changes_no_owner(self) -> None:
        self.assertTrue(all(r["owner_on_main"] == "node-runtime" for r in self.owned if r["strength"] == "weak"))
        self.assertTrue(all(r["strength"] in ("strong", "probable") for r in rows("moves.tsv")))
        moved = {r["start"] for r in rows("moves.tsv")}
        self.assertEqual({r["start"] for r in self.rows if r["owner_on_main"] == "node-runtime" and not counted(r)} - moved, set())

    def test_measured_tables_add_up(self) -> None:
        unwind = rows("unwind.tsv")
        self.assertEqual([r["start"] for r in unwind], [r["start"] for r in self.owned])
        self.assertEqual(dict(sorted(collections.Counter(r["with_data_windows"] for r in unwind).items())), self.measure["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            mine = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(len(mine), self.measure[section]["referenced_addresses"])
            self.assertEqual(sum(not r["window"] for r in mine), self.measure[section]["without"])
        called = [r for r in rows("calls.tsv") if r["how"] != "address"]
        self.assertEqual([r["target"] for r in called if r["compare_state"] == "none"], self.measure["call_targets"]["without_a_window"])
        self.assertEqual(sum(int(r["fields"]) for r in rows("fields.tsv")), self.measure["relocation_fields"]["fields"])

    def test_operand_classes_add_up(self) -> None:
        want = json.loads((PKT / "operands-counts.json").read_text())["fields"]["node-runtime"]
        have = collections.Counter(r["class"] for r in rows("operands.tsv"))
        self.assertEqual({k: v["fields"] for k, v in want.items()}, dict(have))
        self.assertTrue({r["window"] for r in rows("operands.tsv")} <= {r["start"] for r in self.owned if r["compare_state"] not in ("none", "extent-mismatch")})

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "changed"), ("strength", "none")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if counted(r))[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)

    def decider(self, lines, owner="", types=(), reviewed=False, names=(), hand=None):
        """A Decider over one invented function at 0x10."""
        import types as t

        sys.path.insert(0, str(PKT))
        old = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
        try:
            import node_runtime_inventory as inventory

            d = inventory.Decider.__new__(inventory.Decider)
            d.f = t.SimpleNamespace(locations={0x10: tuple((p, n, 1) for p, n in lines)}, types={0x10: types}, names={0x10: names}, twin={0x10: (1, "x")}, same={(1, "x"): [0x10]})
            d.owners, d.published, d.done = {0x10: owner} if owner else {}, {}, {}
            d.reviewed = {0x10} if reviewed else set()
            d.hand = {0x10: hand} if hand else {}
            d.type_owner, d.travel = {"Rate": ("node-runtime", "strong"), "Fork": ("exchange", "probable")}, {("node/src/gossip_config.rs", 188)}
            return d.decide(0x10)[:3]
        finally:
            sys.path.remove(str(PKT))
            for n in MODULES:
                sys.modules.pop(n, None)
            sys.modules.update(old)

    def test_the_rules_on_invented_functions(self) -> None:
        self.assertEqual(self.decider([("node/src/node.rs", 1)]), ("node-runtime", "R5a", "strong"))
        self.assertEqual(self.decider([("node/src/node.rs", 1), ("l1/src/books.rs", 2)]), ("node-runtime", "R5a", "probable"))
        self.assertEqual(self.decider([("node/src/node.rs", 1), ("node/src/consensus/state.rs", 2)]), ("undecided", "R5a", "weak"))
        self.assertEqual(self.decider([("node/src/node.rs", 1), ("l1/src/abci/state.rs", 2)], reviewed=True), ("undecided", "R7", "weak"))
        self.assertEqual(self.decider([("node/src/gossip_config.rs", 188)]), ("undecided", "R7", "weak"))
        self.assertEqual(self.decider([("base/src/lu.rs", 1)], "consensus"), ("other:consensus", "R7", "weak"))
        self.assertEqual(self.decider([], "node-runtime", ("Rate",)), ("node-runtime", "R1", "strong"))
        self.assertEqual(self.decider([], "node-runtime", ("Fork",)), ("other:exchange", "R1", "probable"))
        self.assertEqual(self.decider([], "node-runtime", ("Rate", "Fork")), ("undecided", "R7", "weak"))
        self.assertEqual(self.decider([], "node-runtime/rust-core"), ("library", "R2", "probable"))
        self.assertEqual(self.decider([("node/src/visor_time_lock.rs", 233)], "node-runtime/rust-alloc"), ("node-runtime", "R2b", "probable"))
        self.assertEqual(self.decider([("node/src/gossip_config.rs", 188)], "node-runtime/rust-alloc"), ("library", "R2", "probable"))
        self.assertEqual(self.decider([], "abci", names=("Hardfork", "version", "round")), ("node-runtime", "R1", "probable"))
        self.assertEqual(self.decider([], "l1-shared", names=("hardfork", "version", "round")), ("other:l1-shared", "R7", "weak"))
        self.assertEqual(self.decider([], "abci", names=("version",)), ("other:abci", "R7", "weak"))
        by_hand = {"decision": "other:foundation/rust-core", "rule": "R2", "strength": "probable", "evidence": "read"}
        self.assertEqual(self.decider([], "node-runtime", hand=by_hand), ("other:foundation/rust-core", "R2", "probable"))

    def test_decisions_by_hand_are_in_the_table(self) -> None:
        table = {r["start"]: r for r in self.rows}
        hand = rows("decisions.tsv")
        self.assertEqual(len({r["start"] for r in hand}), len(hand))
        for r in hand:
            row = table[r["start"]]
            if not row["evidence"].startswith("decisions.tsv"):
                self.fail(r["start"] + " is decided by something else")
            self.assertEqual((row["decision"], row["rule"], row["strength"]), (r["decision"], r["rule"], r["strength"]), r["start"])
            self.assertTrue(r["shows"] == "glue" or r["shows"].startswith("name:"), r["start"])


if __name__ == "__main__":
    unittest.main()
