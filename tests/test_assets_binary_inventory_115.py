import collections
import csv
import hashlib
import json
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-assets-binary-inventory"
MODULES = ("inventory", "bodykeys", "features", "receiver", "spec", "scan", "state", "windows")
GOOD = ("raw-equal", "relocation-qualified")
NOW = {"assets", "info-api", "action-dispatch", "staking", "evm-rpc", "abci", "vaults"}


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def totals(table):
    own = [r for r in table if r["decision"] == "assets"]
    count = lambda k: dict(sorted(collections.Counter(r[k] or "none" for r in own).items()))  # noqa: E731
    return {"functions": len(own), "bytes": sum(int(r["bytes"]) for r in own), **{k: count(k) for k in ("strength", "rule", "how", "compare_state")}}


class AssetsBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. `inventory.py`, `measure.py` and `operands.py` with --check decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())
        cls.owned = [r for r in cls.rows if r["decision"] == "assets"]

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-assets-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'assets_moves.py', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moved.tsv', 'moves.tsv', 'offline.log', 'open.tsv', 'operands.json', 'operands.py', 'operands.tsv', 'rebuild.py', 'receiver.py', 'registered.tsv', 'scan.py', 'spec.py', 'state.py', 'state.tsv', 'summary.json', 'targets.tsv', 'unwind.tsv', 'weak.tsv', 'windows.py'])
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.summary["owned"])
        left = {r["start"] for r in self.owned if r["compare_state"] not in GOOD}
        self.assertEqual(set(self.summary["owned_without_a_matching_window"]), left)
        self.assertEqual({r["start"] for r in rows("open.tsv")}, left)

    def test_a_weak_row_is_not_counted_and_changes_no_owner(self) -> None:
        self.assertTrue(all(r["strength"] in ("strong", "probable") for r in self.owned))
        weak = {r["start"] for r in self.rows if r["decision"] == "undecided"}
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, weak)
        self.assertTrue(all(r["strength"] == "weak" for r in self.rows if r["decision"] == "undecided"))
        for r in rows("moves.tsv"):
            self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            self.assertNotIn(r["start"], weak)
            if r["scope"] == "now":
                self.assertTrue({r["owner_on_main"], r["proposed"]} <= NOW, r["start"])

    def test_every_window_of_assets_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"].split("/")[0] == "assets"]
        self.assertEqual(len(mine), self.summary["registered_under_assets"]["functions"])
        moved = {r["start"] for r in rows("moves.tsv")}
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            stays = r["decision"] in ("assets", "undecided") or r["decision"] == "library" and "/" in r["owner_on_main"]
            self.assertTrue(stays or r["start"] in moved, r["start"])

    def test_moved_windows_are_logged(self) -> None:
        """Each owner move of this packet stands in moved-windows.tsv, with the owner before and after, and assets_moves.py undoes it."""
        path = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"
        with path.open() as f:
            logged = {(r["start_va"], r["window_id"], *("/".join(filter(None, (r[k + "_component"], r[k + "_dependency"]))) for k in ("old", "new")))
                      for r in csv.DictReader(f, delimiter="\t")}
        moved = rows("moved.tsv")
        self.assertTrue(moved)
        before = runpy.run_path(str(PKT / "assets_moves.py"))["before"]
        for r in moved:
            self.assertIn((r["start"], r["window_id"], r["old_owner"], r["new_owner"]), logged)
            component, _, tag = r["new_owner"].partition("/")
            row = {"id": r["window_id"], "component": component} | ({"dependency": tag} if tag else {})
            got, other = before([row, row | {"component": "elsewhere"}])
            self.assertEqual("/".join(filter(None, (got["component"], got.get("dependency")))), r["old_owner"])
            self.assertEqual(other["component"], "elsewhere")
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

    def test_operand_join_counts_every_owned_function(self) -> None:
        table, total = rows("operands.tsv"), json.loads((PKT / "operands.json").read_text())
        self.assertEqual([r["start"] for r in table], [r["start"] for r in self.owned])
        for r in table:
            self.assertEqual(int(r["open"]), sum(int(r[k]) for k in ("differs", "placeholder", "unrecorded", "not_audited")), r["start"])
        self.assertEqual(sum(int(r["open"]) for r in table), total["open_fields"])

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "changed"), ("strength", "none")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if r["decision"] == "assets")[key] = value
            self.assertNotEqual(totals(changed), self.summary["owned"], key)

    def test_hand_decision_needs_its_conditions(self) -> None:
        """A decision made by reading is refused when the call graph no longer shows what decisions.tsv states."""
        sys.path.insert(0, str(PKT))
        old = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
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
            for n in MODULES:
                sys.modules.pop(n, None)
            sys.modules.update(old)


if __name__ == "__main__":
    unittest.main()
