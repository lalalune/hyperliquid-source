"""Regression: duplicate-evidence guards must be present in the checked test."""
from pathlib import Path
import unittest

TARGET = Path(__file__).resolve().parents[1] / 'tests/test_four_list_owner_moves_115.py'


class Exact(unittest.TestCase):
    def test_guards_present(self):
        src = TARGET.read_text()
        self.assertIn('duplicate window start', src)
        self.assertIn('duplicate manifest entry', src)
        self.assertIn('duplicate type row', src)
        self.assertIn('duplicate holder row', src)
        self.assertIn('duplicate moved window', src)


if __name__ == "__main__":
    unittest.main()
