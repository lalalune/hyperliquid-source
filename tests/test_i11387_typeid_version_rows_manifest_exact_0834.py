"""Regression: test_i11387_typeid_version_rows must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11387_typeid_version_rows.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'calibration.json', 'check_lock.py', 'generic.py', 'lock-check.log', 'offline.log', 'proven-rows.json', 'search/calibration.rs', 'search/graph_search.rs', 'search/url.tsv', 'search/url.vars', 'search/w2_search.py', 'types-w2.json', 'types.json', 'units-w2.tsv', 'units.tsv', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
