import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-owned-inventory"
sys.path.insert(0, str(ROOT / "tools"))


def rows(name):
    with (PACKET / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))


class FoundationOwnedInventory(unittest.TestCase):
    def test_rebuild_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "inventory.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("self-test ok", run.stdout)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file()
                         and (ROOT / "artifacts/node/115/hl-node").stat().st_size > 1 << 20, "target binary is not present")
    def test_callers_decode_again(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "callers.py"), "--check"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_caller_rule_rows_are_not_counted(self):
        moved = [r for r in rows("candidates.tsv") if "direct callers registered" in r["evidence"]]
        self.assertEqual(len(moved), 8)
        self.assertEqual(sum(int(r["size"]) for r in moved), 11944)
        self.assertTrue(all(r["class"] == "lead-elsewhere" for r in moved))

    def test_split_and_totals(self):
        records = json.loads((PACKET / "records.json").read_text())
        inventory, candidates = rows("inventory.tsv"), rows("candidates.tsv")
        self.assertEqual(len(inventory) + len(candidates), records["functions"])
        self.assertEqual(len(inventory), records["counted_functions"])
        self.assertEqual(sum(int(r["size"]) for r in inventory), records["counted_bytes"])
        not_counted = {"registered_elsewhere", "owner-elsewhere", "lead-elsewhere", "unknown"}
        self.assertFalse({r["class"] for r in inventory} & not_counted)
        self.assertTrue({r["class"] for r in candidates} <= not_counted)
        starts = [r["start_va"] for r in inventory + candidates]
        self.assertEqual(len(starts), len(set(starts)))

    def test_catalogue_uses_this_inventory_not_the_mapped_one(self):
        import catalogue
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["replaces_scope_of"], ["RE-001-node115-foundation-mapped-inventory"])
        coverage = {"windows": []}
        components = [{"id": "foundation"}]
        code = catalogue.module_code(ROOT, components, coverage)["foundation"]
        expected = {int(r["start_va"], 16) for r in rows("inventory.tsv")}
        self.assertEqual(set(code), expected)

    def test_total_is_not_claimed_while_rows_are_leads(self):
        classes = json.loads((PACKET / "records.json").read_text())["classes"]
        progress = json.loads((ROOT / "research/progress.json").read_text())["components"]["foundation"]
        if any(name.startswith("lead-") for name in classes):
            self.assertIsNone(progress["total_function_windows"])
            self.assertFalse(progress["gates"]["identity"])


if __name__ == "__main__":
    unittest.main()
