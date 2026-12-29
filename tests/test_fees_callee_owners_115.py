"""Owners of the uncompared callees of the fees mapped inventory (issue 3913)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-callee-owners"


def load_check():
    spec = importlib.util.spec_from_file_location("fees_callee_owners_115", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesCalleeOwnersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = load_check()
        cls.saved = json.loads((HERE / "records.json").read_text())

    def test_saved_records_are_valid(self):
        self.check.validate(self.saved)

    def test_current_callees_are_a_subset_with_the_same_owners(self):
        now = self.check.derive()
        self.check.validate(now)
        saved = {r["start"]: r for r in self.saved["rows"]}
        for row in now["rows"]:
            self.assertIn(row["start"], saved)
            self.assertEqual(row, saved[row["start"]])

    def test_changed_facts_are_rejected(self):
        for change in (
                lambda r: r.update(inventory_fdes=269),
                lambda r: r["rows"][0].update(fees_callers=[]),
                lambda r: r["rows"][0].update(owner="", **{"class": "lead"}),
                lambda r: r["rows"][0].update(**{"class": "guess"}),
                lambda r: r["rows"].pop()):
            bad = copy.deepcopy(self.saved)
            change(bad)
            with self.assertRaises(ValueError):
                self.check.validate(bad)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fees-callee-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.py', 'offline.log', 'records.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ")
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), want, name)


if __name__ == "__main__":
    unittest.main()
