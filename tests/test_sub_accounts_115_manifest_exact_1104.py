"""Regression: test_sub_accounts_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_sub_accounts_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-010-i11358-sub-accounts/README.md', 'research/work-items/RE-010-i11358-sub-accounts/check.py', 'research/work-items/RE-010-i11358-sub-accounts/offline.log', 'research/work-items/RE-010-i11358-sub-accounts/readers.tsv', 'research/work-items/RE-010-i11358-sub-accounts/vectors.tsv']", src)

if __name__ == "__main__":
    unittest.main()
