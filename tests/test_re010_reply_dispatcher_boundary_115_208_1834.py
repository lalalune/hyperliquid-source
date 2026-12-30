"""Regression: test_re010_reply_dispatcher_boundary_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re010_reply_dispatcher_boundary_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cases.json', 'census.json', 'checks.txt', 'plan.json', 'records.json', 'verify_packet.py']", src)
if __name__ == "__main__":
    unittest.main()
