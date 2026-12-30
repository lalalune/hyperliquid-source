import collections
import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-info-api-binary-inventory"
MATCHED = ("raw-equal", "relocation-qualified")


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def counted(r):
    return r["decision"] == "info-api" or (r["decision"] == "undecided" and r["lead"] == "info-api")


def totals(table):
    own = [r for r in table if counted(r)]
    return {
        "functions": len(own),
        "bytes": sum(int(r["bytes"]) for r in own),
        "states": dict(sorted(collections.Counter(r["compare_state"] or "none" for r in own).items())),
        "without": [r["start"] for r in own if r["compare_state"] not in MATCHED],
    }


class InfoApiBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. The --check runs of the packet decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.measure = json.loads((PKT / "measure.json").read_text())

    def wanted(self):
        c = self.summary["counted"]
        return {**{k: c[k] for k in ("functions", "bytes", "states")}, "without": self.summary["counted_without_a_match"]}

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        here = {str(p.relative_to(PKT)) for p in PKT.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(listed, here - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-info-api-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.py', 'differences.tsv', 'features.py', 'glue.py', 'inventory.py', 'inventory.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'scan.py', 'summary.json', 'tables.json', 'tables.py', 'tables/build.sh', 'tables/probe.rs', 'unwind.tsv', 'weak.tsv'])

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        self.assertEqual(totals(self.rows), self.wanted())
        self.assertEqual(self.summary["counted"]["functions"], self.measure["owned_functions"])

    def test_a_changed_row_changes_the_totals(self) -> None:
        changed = [dict(r) for r in self.rows]
        next(r for r in changed if counted(r))["decision"] = "library"
        self.assertNotEqual(totals(changed), self.wanted())

    def test_gaps_are_reported(self) -> None:
        unwind = collections.Counter(r["verdict"] for r in rows("unwind.tsv"))
        self.assertEqual(dict(unwind), self.measure["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            part = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(sum(not r["window"] for r in part), self.measure[section]["without"])
        gone = {r["target"] for r in rows("calls.tsv") if r["how"] != "address" and r["compare_state"] not in MATCHED}
        self.assertEqual(gone, set(self.measure["call_targets"]["without_a_window"]))

    def test_weak_rows_change_no_owner(self) -> None:
        for r in rows("moves.tsv"):
            self.assertNotEqual(r.get("strength"), "weak")
        self.assertEqual({r["start"] for r in rows("weak.tsv")}, {r["start"] for r in self.rows if counted(r) and r["strength"] == "weak"})


if __name__ == "__main__":
    unittest.main()
