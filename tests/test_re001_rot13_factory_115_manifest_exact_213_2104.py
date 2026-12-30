"""Regression: research/work-items/RE-001-rot13-factory-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-rot13-factory-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5d405b0.objdump.txt', 'fn-5e32b10.objdump.txt', 'fn-5e332c0.objdump.txt', 'fn-5fef990.objdump.txt', 'fn-5fef9a0.objdump.txt', 'fn-5fef9b0.objdump.txt', 'fn-5fef9f0.objdump.txt', 'fn-5ff0130.objdump.txt', 'fn-5ff0250.objdump.txt', 'fn-5ff0300.objdump.txt', 'fn-5ff7120.objdump.txt', 'fn-5ff7c90.objdump.txt', 'fn-61d1540.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'maps.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
