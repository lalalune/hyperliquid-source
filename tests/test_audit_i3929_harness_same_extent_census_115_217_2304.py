"""Regression: test_audit_i3929_harness_same_extent_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_harness_same_extent_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'maintenance-replay/README.md', 'maintenance-replay/after.log', 'maintenance-replay/before.log', 'maintenance-replay/target.log', 'offline.log', 'peer-comparisons.tsv', 'rematch-replay/README.md', 'rematch-replay/after.log', 'rematch-replay/before.log']", src)
if __name__ == "__main__":
    unittest.main()
