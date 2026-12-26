"""Regression: test_storage_i3910_prefix_db_and_tar_complete_115 must not false-pass on dropped/substring evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_i3910_prefix_db_and_tar_complete_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual({", src)
        self.assertIn("'README.md', 'bodies.bin'", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
