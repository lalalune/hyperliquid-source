"""Regression: test_location_attribution_conflicts_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_location_attribution_conflicts_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bincode.py', 'conflicts.json', 'conflicts.py', 'locfiles.py', 'offline.log', 'run.sh']", src)
if __name__ == "__main__":
    unittest.main()
