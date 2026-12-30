"""Regression: test_transport_4of4_dec24_raw_equal_wave10_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_raw_equal_wave10_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(name for _, name in rows)", src)
        self.assertIn("['README.md', 'offline.log', 'placed.bin', 'records.json', 'rule.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
