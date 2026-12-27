"""Regression: test_node115_zstd_merged_pools must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_zstd_merged_pools.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'offline.log', 'pool.bin', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
