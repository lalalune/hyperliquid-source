"""Regression: test_audit_i8595_panic_location_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i8595_panic_location_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'location_audit.py', 'offline.log', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
