"""Regression: test_revm_version_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_revm_version_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'crates.sha256', 'excerpts.tsv', 'offline.log', 'revm-deps.json', 'score.py', 'sets.json']", src)
if __name__ == "__main__":
    unittest.main()
