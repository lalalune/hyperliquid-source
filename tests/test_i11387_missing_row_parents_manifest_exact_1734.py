"""Regression: test_i11387_missing_row_parents must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11387_missing_row_parents.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'manifests.json', 'offline.log', 'parents.py', 'rows.json']", src)
        self.assertIn("['README.md', 'builds.json', 'compare.py', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
