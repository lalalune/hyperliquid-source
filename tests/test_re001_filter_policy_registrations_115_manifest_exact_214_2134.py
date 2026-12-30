"""Regression: research/work-items/RE-001-filter-policy-registrations-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-filter-policy-registrations-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-612d2a0.objdump.txt', 'fn-612de10.objdump.txt', 'fn-61338a0.objdump.txt', 'fn-61339e0.objdump.txt', 'fn-6133b30.objdump.txt', 'fn-6133c80.objdump.txt', 'fn-6133dc0.objdump.txt', 'fn-6133ef0.objdump.txt', 'fn-6134010.objdump.txt', 'fn-6134130.objdump.txt', 'fn-6137810.objdump.txt', 'fn-6137fe0.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
