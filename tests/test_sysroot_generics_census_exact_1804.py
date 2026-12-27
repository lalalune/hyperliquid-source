"""Regression: duplicate-evidence guards must be present in the checked test."""
from pathlib import Path
import unittest

TARGET = Path(__file__).resolve().parents[1] / 'tests/test_sysroot_generics_census_115.py'


class Exact(unittest.TestCase):
    def test_guards_present(self):
        src = TARGET.read_text()
        self.assertIn('duplicate manifest entry', src)
        self.assertIn('duplicate census start', src)
        self.assertIn('duplicate relative relocation', src)
        self.assertIn('duplicate registry start', src)
        self.assertIn('non-positive read', src)


if __name__ == "__main__":
    unittest.main()
