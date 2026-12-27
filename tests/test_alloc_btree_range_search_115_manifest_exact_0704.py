"""Regression: test_alloc_btree_range_search_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_alloc_btree_range_search_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'offline.log', 'probe.rs', 'rebuilt.hex', 'records.json', 'register.py', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
