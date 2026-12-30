"""Regression: test_storage_4of4_dec24_unwind_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_4of4_dec24_unwind_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'archive-index-clone/Cargo.lock', 'archive-index-clone/Cargo.toml', 'archive-index-clone/src/main.rs', 'offline.log', 'records.json', 'results.tsv', 'table-entry/Cargo.lock', 'table-entry/Cargo.toml', 'table-entry/src/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
