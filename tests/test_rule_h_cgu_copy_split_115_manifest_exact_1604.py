"""Regression: test_rule_h_cgu_copy_split_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rule_h_cgu_copy_split_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'offline.log', 'run.sh', 'split.json', 'split.py', 'spot.py']", src)
if __name__ == "__main__":
    unittest.main()
