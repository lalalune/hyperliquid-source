"""Regression: research/work-items/RE-001-provider-dispatch-factory-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-provider-dispatch-factory-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5ff0300.objdump.txt', 'fn-5ff9fe0.objdump.txt', 'fn-5ffa710.objdump.txt', 'fn-5ffabd0.objdump.txt', 'fn-5ffae10.objdump.txt', 'fn-5ffba10.objdump.txt', 'fn-5ffbde0.objdump.txt', 'fn-60bb890.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'maps.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
