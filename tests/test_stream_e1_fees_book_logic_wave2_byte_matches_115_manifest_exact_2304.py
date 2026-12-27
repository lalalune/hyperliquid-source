"""Regression: test_stream_e1_fees_book_logic_wave2_byte_matches_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_stream_e1_fees_book_logic_wave2_byte_matches_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'lib_pic.rs', 'lib_pie.rs', 'records.json', 'stubs.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
