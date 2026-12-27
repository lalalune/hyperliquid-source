"""Regression: duplicate-evidence guards must be present in the checked test."""
from pathlib import Path
import unittest

TARGET = Path(__file__).resolve().parents[1] / 'tests/test_node115_alloc_promotion_tree_rows.py'


class Exact(unittest.TestCase):
    def test_guards_present(self):
        src = TARGET.read_text()
        self.assertIn('duplicate record start', src)
        self.assertIn('duplicate registry start', src)
        self.assertIn('source slice outside bodies.bin', src)
        self.assertIn('relocation field outside body', src)


if __name__ == "__main__":
    unittest.main()
