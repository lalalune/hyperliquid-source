"""Regression: test_locus_ust_removal_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_locus_ust_removal_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-010-i11358-locus-ust-removal/README.md', 'research/work-items/RE-010-i11358-locus-ust-removal/check.py', 'research/work-items/RE-010-i11358-locus-ust-removal/follow.py', 'research/work-items/RE-010-i11358-locus-ust-removal/functions.tsv', 'research/work-items/RE-010-i11358-locus-ust-removal/offline.log', 'research/work-items/RE-010-i11358-locus-ust-removal/reach.tsv', 'research/work-items/RE-010-i11358-locus-ust-removal/sites.tsv', 'tests/test_locus_ust_removal_115.py']", src)

if __name__ == "__main__":
    unittest.main()
