"""Regression: test_re015_abstraction_kind_codec_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re015_abstraction_kind_codec_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compare-literals.tsv', 'functions.tsv', 'instructions.tsv', 'jump-table.tsv', 'length-dispatch.tsv', 'negative-controls.tsv', 'paths.tsv', 'summary.json', 'variant-pool.tsv', 'visitor-cases.tsv']", src)
if __name__ == "__main__":
    unittest.main()
