"""Regression: research/work-items/RE-001-type22-delegates-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-type22-delegates-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bss-string-lea.tsv', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5d32a30-getid.objdump.txt', 'fn-60971c0-serializer-helper.objdump.txt', 'fn-60986b0-slot10-configure-core.objdump.txt', 'fn-609a740-type22-delegate.objdump.txt', 'fn-609de80-slot12-nested-serializer.objdump.txt', 'fn-61d1390-ends-with.objdump.txt', 'fn-61d13e0-string-compare.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
