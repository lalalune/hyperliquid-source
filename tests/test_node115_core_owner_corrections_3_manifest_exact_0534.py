"""Regression: test_node115_core_owner_corrections_3 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_core_owner_corrections_3.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'correct.py', 'offline.log', 'owners.json'}", src)

if __name__ == "__main__":
    unittest.main()
