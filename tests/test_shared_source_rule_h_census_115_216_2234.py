"""Regression: test_shared_source_rule_h_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_shared_source_rule_h_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'breakdown.py', 'census.json', 'census.py', 'offline.log', 'run.sh', 'spot.py']", src)
if __name__ == "__main__":
    unittest.main()
