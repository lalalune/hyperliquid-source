"""Regression: research/work-items/RE-001-refresh-callee-8a0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-refresh-callee-8a0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bump_counter.txt', 'caller_5ef0390.txt', 'caller_5ef9520.txt', 'callers.tsv', 'census.py', 'cleanup.txt', 'const_minus1.txt', 'const_zero.txt', 'export_excerpts.py', 'filler.txt', 'frames.txt', 'init_record.txt', 'main.txt', 'pid_wrapper.txt', 'produce_identity.txt', 'range_begin.txt', 'range_end.txt', 'records.json', 'relocations.txt', 'site-5d7e0d7.txt', 'site-5ef03d5.txt', 'site-5ef9565.txt', 'store_value.txt', 'string_move.txt', 'verify.py', 'walker.txt', 'walker70.txt', 'walker78.txt']", src)
if __name__ == "__main__":
    unittest.main()
