"""Regression: test_storage_component_identity_3910_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_component_identity_3910_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'baseline/differences.tsv', 'baseline/extended.json', 'baseline/records.json', 'bindings.json', 'bindings.py', 'cells.tsv', 'checkpoint.tsv', 'data.tsv', 'edges.py', 'edges.tsv', 'entry8.json', 'functions.tsv', 'graph.json', 'historical-after.log', 'historical-before.log', 'indirect.tsv', 'liner-after.log', 'liner-before.log', 'linux32b.log', 'mapped.tsv', 'overlaps.json', 'paired-sources.json', 'profiles.tsv', 'rebased.tsv', 'recursive.tsv', 'remaining.tsv', 'review.json', 'review.py', 'sites.tsv', 'slots.tsv', 'src32b.sha256', 'wave32.json', 'wave33.json', 'wave34.json', 'wave38.json', 'wave45.json', 'wave46.json', 'wave48.json']", src)
if __name__ == "__main__":
    unittest.main()
