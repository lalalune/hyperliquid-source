import collections
import csv
import hashlib
import json
import lzma
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-exchange-binary-inventory"
SHARED = ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory"
MODULES = ("exchange_inventory", "l1_shared_inventory", "bodykeys", "features", "scan", "shapes", "spec")


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


class ExchangeBinaryInventory115Test(unittest.TestCase):
    """The tables and their totals. The three --check commands of the packet decide and measure again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.path = list(sys.path)
        cls.old = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
        sys.path.insert(0, str(PKT))
        import exchange_inventory
        cls.X = exchange_inventory
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.bar = json.loads((PKT / "bar.json").read_text())
        cls.listed = [r for r in cls.rows if r["decision"] in ("owned", "held")]

    @classmethod
    def tearDownClass(cls) -> None:
        sys.path[:] = cls.path
        for n in MODULES:
            sys.modules.pop(n, None)
        sys.modules.update(cls.old)

    def test_manifest(self) -> None:
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-exchange-binary-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.json', 'audit.py', 'bar.json', 'bar.py', 'callees.tsv', 'calls.tsv', 'data.tsv', 'evidence.json.xz', 'exchange_checks.py', 'exchange_inventory.py', 'fields.tsv', 'inventory.tsv', 'moves.tsv', 'offline.log', 'open.tsv', 'operands-open.tsv', 'operands.tsv.xz', 'registered-near.tsv', 'reuse.tsv', 'review.tsv', 'summary.json', 'undecided.tsv', 'unwind.tsv'])

    def test_totals_and_tables_follow_from_the_inventory(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        now = self.X.summarize(self.rows)
        self.assertEqual({k: self.summary[k] for k in now}, now)
        for name, text in self.X.tables(self.rows).items():
            self.assertEqual(text, (PKT / name).read_text(), name)

    def test_registration_is_no_evidence(self) -> None:
        for r in self.listed:
            if r["decision"] == "held":
                self.assertEqual((r["rule"], r["strength"], r["owner_on_main"]), ("R7", "weak", "exchange"), r["start"])
            else:
                self.assertIn(r["strength"], ("strong", "probable"), r["start"])
                self.assertIn(r["rule"], ("R1", "R4", "R5a", "P", "R2b"), r["start"])

    def test_answers_of_the_review_decide(self) -> None:
        by = {r["start"]: r for r in self.rows}
        for r in rows("review.tsv"):
            self.assertIn(r["strength"], ("strong", "probable", "weak"), r["start"])
            row = by.get(r["start"])
            if r["owner"] == "exchange":
                self.assertEqual((row["decision"], row["found_by"]), ("owned", "review"), r["start"])
            elif row and r["owner"] == "undecided":
                self.assertNotEqual(row["decision"], "owned", r["start"])
            elif row:
                self.assertEqual(row["decision"], "other:" + r["owner"], r["start"])

    def test_every_open_function_is_named(self) -> None:
        want = {r["start"] for r in self.listed if r["compare_state"] in ("none", "unmatched")}
        self.assertEqual({r["start"] for r in rows("open.tsv")}, want)

    def test_measured_tables_add_up(self) -> None:
        unwind = rows("unwind.tsv")
        self.assertEqual([r["start"] for r in unwind], [r["start"] for r in self.listed])
        self.assertEqual(dict(sorted(collections.Counter(r["verdict"] for r in unwind).items())), self.bar["unwind"])
        for section in (".rodata", ".data.rel.ro", ".data"):
            mine = [r for r in rows("data.tsv") if r["section"] == section]
            self.assertEqual(len(mine), self.bar[section]["referenced_addresses"])
            self.assertEqual(sum(not r["window"] for r in mine), self.bar[section]["without"])
        called = [r for r in rows("calls.tsv") if r["how"] != "address"]
        self.assertEqual([r["target"] for r in called if r["compare_state"] == "none"], self.bar["call_targets"]["without_a_window"])
        self.assertEqual(len(rows("fields.tsv")), self.bar["open_relocation_fields"]["fields"])

    def test_the_audit_covers_the_matching_windows(self) -> None:
        doc = json.loads(lzma.decompress((PKT / "evidence.json.xz").read_bytes()))
        self.assertEqual({"%#x" % w["start"] for w in doc["windows"]}, {r["start"] for r in self.listed if r["compare_state"] in ("raw-equal", "relocation-qualified")})
        counted = collections.Counter(f[3] for w in doc["windows"] for f in w["fields"])
        kept = json.loads((PKT / "audit.json").read_text())["fields"]["exchange"]
        self.assertEqual(dict(counted), {k: v["fields"] for k, v in kept.items()})

    def test_corrupted_rows_are_noticed(self) -> None:
        for key, value in (("decision", "library"), ("bytes", "1"), ("compare_state", "none"), ("strength", "weak"), ("owner_on_main", "fees")):
            changed = [dict(r) for r in self.rows]
            next(r for r in changed if r["decision"] == "owned" and r[key] != value)[key] = value
            now = self.X.summarize(changed)
            self.assertNotEqual({k: self.summary[k] for k in now}, now, key)


if __name__ == "__main__":
    unittest.main()
