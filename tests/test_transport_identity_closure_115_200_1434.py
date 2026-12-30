"""Regression: test_transport_identity_closure_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_identity_closure_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'builds.tsv', 'closure.py', 'controls.py', 'destinations.tsv', 'functions.tsv', 'locations.tsv', 'measure.json', 'offline.log', 'placements.tsv', 'predictions.tsv', 'rows.json', 'sources.py', 'statics.tsv']", src)
if __name__ == "__main__":
    unittest.main()
