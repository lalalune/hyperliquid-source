"""Regression: test_begin_block_whole_run_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_begin_block_whole_run_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'offline.log', 'README.md', 'target.txt', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
