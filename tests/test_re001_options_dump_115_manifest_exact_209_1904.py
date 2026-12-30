"""Regression: research/work-items/RE-001-options-dump-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-options-dump-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'dump-60b50c0.objdump.txt', 'enum-table.tsv', 'enumfn-5d8b3c0.objdump.txt', 'export_excerpts.py', 'fields.tsv', 'frames.txt', 'gen_records.py', 'helper-5fceda0.objdump.txt', 'helper-nolevel-5fceea0.objdump.txt', 'host-5d954b0.objdump.txt', 'levels.tsv', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
