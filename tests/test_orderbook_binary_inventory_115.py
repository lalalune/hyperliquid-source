import collections
import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def counted(r):
    return r["decision"] in ("orderbook", "held", "lead") and not r["counted_by"]


def totals(table):
    mine = [r for r in table if counted(r)]
    part = lambda x: {"functions": len(x), "bytes": sum(int(r["bytes"]) for r in x)}  # noqa: E731
    by = lambda k: {v: part([r for r in mine if r[k] == v]) for v in sorted({r[k] for r in mine})}  # noqa: E731
    return {"list": part(mine), "by_decision": by("decision"), "by_strength": by("strength"), "by_state": by("compare_state")}


class OrderbookBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. The --check modes of decide.py, measure.py and operands.py work from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.mine = [r for r in cls.rows if counted(r)]
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-orderbook-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'calls.tsv', 'counts.json', 'data.tsv', 'decide.py', 'evidence.json.xz', 'fields.tsv', 'findings.tsv.xz', 'inventory.tsv', 'measure.json', 'measure.py', 'notable.tsv', 'ob_checks.py', 'ob_placed.py', 'ob_spec.py', 'offline.log', 'open.tsv', 'operands.py', 'placed.tsv', 'proposals.tsv', 'reuse.tsv', 'summary.json', 'unwind.tsv'])

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        for r in self.rows:
            self.assertEqual(int(r["end"], 16) - int(r["start"], 16), int(r["bytes"]), r["start"])
        for key, value in totals(self.rows).items():
            self.assertEqual(value, self.summary[key], key)
        self.assertEqual({r["start"] for r in rows("open.tsv")}, {r["start"] for r in self.mine if r["compare_state"] != "raw-equal"})

    def test_a_weak_row_changes_no_owner(self) -> None:
        for r in self.rows:
            if r["decision"] == "orderbook":
                self.assertIn(r["strength"], ("strong", "probable"), r["start"])
            if r["decision"] == "held":
                self.assertEqual((r["owner_on_main"], r["strength"]), ("orderbook", "weak"), r["start"])
            if r["decision"] in ("lead", "undecided"):
                self.assertEqual((r["owner_on_main"], r["strength"]), ("", "weak"), r["start"])
        for r in rows("proposals.tsv"):
            self.assertTrue(r["strength"] != "weak" or r["counted_by"], r["start"])
            self.assertIn("orderbook", (r["owner_on_main"], r["proposed"]), r["start"])

    def test_measured_tables_add_up(self) -> None:
        unwind = rows("unwind.tsv")
        self.assertEqual([r["start"] for r in unwind], [r["start"] for r in self.mine])
        self.assertEqual(dict(sorted(collections.Counter(r["verdict"] for r in unwind).items())), self.measure["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            mine = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(len(mine), self.measure[section]["referenced_addresses"])
            self.assertEqual(sum(not r["window"] for r in mine), self.measure[section]["without"])
        direct = [r for r in rows("calls.tsv") if r["how"] != "address"]
        self.assertEqual(dict(sorted(collections.Counter(r["compare_state"] for r in direct).items())), self.measure["call_and_jump_targets"]["states"])
        self.assertEqual(len(rows("fields.tsv")), self.measure["open_fields"]["fields"])
        windows = {r["start"] for r in self.mine if r["compare_state"] not in ("none", "other-extent")}
        self.assertEqual({r["start"] for r in rows("placed.tsv")}, windows)

    def test_reviewed_corrections_hold(self) -> None:
        """Drop glue and the Debug bodies of the assets types Side and SideMap are not counted."""
        counted_starts = {r["start"] for r in self.mine}
        by_start = {r["start"]: r for r in self.rows}
        for start in ("0x5a3e1d0", "0x5a40ae0"):
            self.assertNotIn(start, counted_starts)
            self.assertEqual(by_start[start]["decision"], "other:foundation/rust-core")
        shown = [r for r in self.rows if r["evidence"].startswith("Debug body of Side")]
        self.assertEqual(len(shown), 15)
        self.assertEqual({r["decision"] for r in shown}, {"other:assets"})
        self.assertFalse(counted_starts & {r["start"] for r in shown})

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "x"), ("strength", "x"), ("counted_by", "fees")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if counted(r))[key] = value
            self.assertNotEqual(totals(changed), totals(self.rows), key)

    def test_a_travelling_line_decides_nothing(self) -> None:
        """rules.md: a source line that is also inlined into code of other components shows no owner."""
        sys.path.insert(0, str(PKT))
        old = sys.modules.pop("ob_spec", None)
        try:
            import ob_spec
        finally:
            sys.path.remove(str(PKT))
            sys.modules.pop("ob_spec", None)
            if old:
                sys.modules["ob_spec"] = old
        travel = {"%s:%d" % x for x in ob_spec.TRAVEL}
        own = [r for r in self.rows if r["evidence"].startswith("own source line ")]
        self.assertTrue(own)
        for r in own:
            self.assertTrue(set(r["evidence"].split()[3:]) - travel, r["start"])


if __name__ == "__main__":
    unittest.main()
