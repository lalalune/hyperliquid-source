import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-built-gate-recheck'
SPEC = importlib.util.spec_from_file_location('built_gate_recheck_115', PACKET / 'recheck.py')
recheck = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recheck)


class BuiltGateRecheck115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = recheck.load()
        cls.readme = (PACKET / 'README.md').read_text()
        cls.tree = recheck.crates()

    def test_records_match_readme_and_tree(self):
        total, failing, _ = recheck.check(self.rows, self.readme, self.tree)
        self.assertEqual((total, failing), (368, 5))
        self.assertEqual(sum(row[4] for row in self.rows), 4714)
        self.assertEqual(sum(row[5] for row in self.rows), 0)

    def test_every_recorded_failure_needs_registry_packages(self):
        for _, crate, registry, result, _, _ in self.rows:
            self.assertEqual(result != 'pass', registry > 0, crate)

    def test_changed_records_are_rejected(self):
        self.assertEqual(recheck.controls(self.rows, self.readme, self.tree), 3)


if __name__ == '__main__':
    unittest.main()
