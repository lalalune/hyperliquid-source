"""Regression: test_dex_kind_state_codec_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_kind_state_codec_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callee-roles.tsv', 'failure-cases.tsv', 'functions.tsv', 'instructions.tsv', 'negative-controls.tsv', 'paths.tsv', 'serializer-cases.tsv', 'serializer-literals.tsv', 'summary.json', 'variant-pool.tsv', 'visitor-cases.tsv', 'visitor-literals.tsv']", src)
if __name__ == "__main__":
    unittest.main()
