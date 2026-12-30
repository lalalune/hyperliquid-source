"""Regression: test_spot_whole_call_fees_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_spot_whole_call_fees_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/exchange/tests/data/spot_fees_call_115.tsv', '../../../src/exchange/tests/spot_call_115.rs', '../../../tests/test_spot_whole_call_fees_115.py', 'README.md', 'fees.log', 'fees.py', 'rust.log']", src)
if __name__ == "__main__":
    unittest.main()
