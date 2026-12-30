"""Regression: research/work-items/RE-001-parse-then-apply-wrapper-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-parse-then-apply-wrapper-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5e317a0-caller-a.objdump.txt', 'fn-5e34160-caller-b.objdump.txt', 'fn-60c0e90-overflow-insert.objdump.txt', 'fn-60c1190-map-parse.objdump.txt', 'fn-60c18b0-apply-loop.objdump.txt', 'fn-60c1bb0-wrapper.objdump.txt', 'fn-60c1d50-caller-c.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'shared-helper-counts.tsv', 'static-maps-lea.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
