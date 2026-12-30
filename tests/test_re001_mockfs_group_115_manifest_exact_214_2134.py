"""Regression: research/work-items/RE-001-mockfs-group-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-mockfs-group-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5fe58b0-mockfs-creator-invoke.objdump.txt', 'fn-6028a60-mock-filesystem-ctor.objdump.txt', 'fn-6028bb0-mockfs-dtor.objdump.txt', 'fn-6028d80-mockenv-create.objdump.txt', 'fn-6029d10-static-initializer.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
