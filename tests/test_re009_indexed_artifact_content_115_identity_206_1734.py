"""Regression: test_re009_indexed_artifact_content_115_identity must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re009_indexed_artifact_content_115_identity.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callees.tsv', 'entry-cases.tsv', 'enum-cases.tsv', 'functions.tsv', 'ident-cases.tsv', 'instructions.tsv', 'jump-tables.tsv', 'name-pools.tsv', 'negative-controls.tsv', 'seed-cases.tsv', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
