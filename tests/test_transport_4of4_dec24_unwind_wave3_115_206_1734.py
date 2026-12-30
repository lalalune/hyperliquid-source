"""Regression: test_transport_4of4_dec24_unwind_wave3_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_unwind_wave3_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/blocking-recv/Cargo.lock', 'harness/blocking-recv/Cargo.toml', 'harness/greeting-two-pass/Cargo.lock', 'harness/greeting-two-pass/Cargo.toml', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
