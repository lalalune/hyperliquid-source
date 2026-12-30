"""Regression: research/work-items/RE-001-options-map-host-e510-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-options-map-host-e510-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bss-string-lea.tsv', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5d2e770-base-predicate.objdump.txt', 'fn-5d35070-release-helper.objdump.txt', 'fn-5d36110-map-dtor.objdump.txt', 'fn-6098510-pre-step.objdump.txt', 'fn-609de80-slot12.objdump.txt', 'fn-609e510-host.objdump.txt', 'fn-60c1190-map-parse.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'records.json', 'shared-helper-counts.tsv', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
