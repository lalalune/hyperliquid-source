"""Regression: test_begin_block_active_run_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_begin_block_active_run_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/exchange/tests/data/begin_block_active_115.tsv', 'README.md', 'offline.log', 'order.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
