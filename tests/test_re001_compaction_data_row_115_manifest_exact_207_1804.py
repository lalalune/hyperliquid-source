"""Regression: research/work-items/RE-001-compaction-data-row-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-compaction-data-row-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'accessor.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'humansize.txt', 'intfmt.txt', 'label_assign.txt', 'main.txt', 'node_create.txt', 'outer_insert.txt', 'priority_name.txt', 'records.json', 'relocations.txt', 'site-5ef6b84.txt', 'site-5ef6e09.txt', 'site-5ef70de.txt', 'site-5ef72dd.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
