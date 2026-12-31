"""Regression: test_re010_env79_variant_matchers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re010_env79_variant_matchers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cases.tsv', 'decoder-bindings.tsv', 'functions.tsv', 'insns.tsv', 'jump-tables.tsv', 'lsda-call-sites.tsv', 'matchers.rs.txt', 'mutants.tsv', 'names.tsv', 'summary.json', 'unwind-cases.tsv']", src)
if __name__ == "__main__":
    unittest.main()
