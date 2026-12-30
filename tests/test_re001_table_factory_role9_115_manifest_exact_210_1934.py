"""Regression: research/work-items/RE-001-table-factory-role9-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-table-factory-role9-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'destroy_dispatch.txt', 'export_excerpts.py', 'frames.txt', 'impl_ctor.txt', 'records.json', 'release.txt', 'relocations.txt', 'table_init.txt', 'tree_copy.txt', 'verify.py', 'wrapper.txt']", src)
if __name__ == "__main__":
    unittest.main()
