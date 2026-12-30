"""Regression: research/work-items/RE-001-encrypted-fs-factory-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-encrypted-fs-factory-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5fe5700.objdump.txt', 'fn-5fe7080.objdump.txt', 'fn-5fe70b0.objdump.txt', 'fn-5fe7210.objdump.txt', 'fn-5fe7a20.objdump.txt', 'fn-5fe7ee0.objdump.txt', 'fn-5feb760.objdump.txt', 'fn-5febf50.objdump.txt', 'fn-5fef930.objdump.txt', 'fn-5ff3000.objdump.txt', 'fn-5ff3050.objdump.txt', 'fn-5ff6690.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'maps.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
