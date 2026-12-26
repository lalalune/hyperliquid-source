import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3917-bridge-binary-inventory"


def rows(name):
    with (PKT / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


class BridgeBinaryInventory115Test(unittest.TestCase):
    """The table and its totals. `inventory.py --check` decides every row again from the binary."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = rows("inventory.tsv")
        cls.summary = json.loads((PKT / "summary.json").read_text())
        cls.counted = [r for r in cls.rows if r["decision"] == "bridge" or (r["decision"] == "undecided" and r["owner_on_main"] == "bridge")]

    def test_manifest(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'anchors.tsv', 'checks.py', 'decisions.tsv', 'features.py', 'inventory.py', 'inventory.tsv', 'offline.log', 'open.tsv', 'rules.py', 'scan.py', 'spec.py', 'summary.json'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals_follow_from_the_table(self) -> None:
        self.assertEqual(len({r["start"] for r in self.rows}), len(self.rows))
        states = [r["compare_state"] for r in self.counted]
        self.assertEqual(self.summary["total_function_windows"], len(self.counted))
        self.assertEqual(self.summary["raw_equal_bodies"], states.count("raw-equal"))
        self.assertEqual(self.summary["normalized_only_bodies"], states.count("relocation-qualified"))
        self.assertEqual(self.summary["without_window_or_match"], states.count("none"))
        self.assertEqual({r["start"] for r in rows("open.tsv")}, {r["start"] for r in self.counted if r["compare_state"] != "raw-equal"})

    def test_every_registered_window_is_decided(self) -> None:
        mine = [r for r in self.rows if r["owner_on_main"] == "bridge"]
        self.assertEqual(len(mine), self.summary["registered_under_bridge"]["functions"])
        for r in mine:
            self.assertTrue(r["evidence"], r["start"])
            if r["decision"].startswith("other:"):
                self.assertNotEqual(r["paths"], "bridge", r["start"])

    def test_third_step_instance_is_counted(self) -> None:
        row = next(r for r in self.counted if r["start"] == "0x2922b10")
        self.assertEqual((row["compare_state"], row["owner_on_main"]), ("raw-equal", "bridge"))

    def test_progress_uses_this_count(self) -> None:
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["bridge"]
        self.assertEqual(row["total_function_windows"], self.summary["total_function_windows"])
        self.assertLessEqual(row["raw_equal_bodies"] + row["normalized_only_bodies"], row["total_function_windows"])


if __name__ == "__main__":
    unittest.main()
