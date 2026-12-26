"""Regression: test_whole_match_call_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_whole_match_call_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'replay.py', 'scenarios.py', 'verify.py', 'records.json', 'replay.log', '../../../src/exchange/tests/data/whole_call_115.tsv', '../../../src/exchange/tests/whole_call_115.rs', '../../../tests/test_whole_match_call_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
