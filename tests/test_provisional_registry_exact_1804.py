"""Regression: duplicate-evidence guards must be present in the checked test."""
from pathlib import Path
import unittest

TARGET = Path(__file__).resolve().parents[1] / 'tests/test_transport_provisional_placement_115.py'


class Exact(unittest.TestCase):
    def test_guards_present(self):
        src = TARGET.read_text()
        self.assertIn('duplicate input start', src)
        self.assertIn('duplicate input id', src)
        self.assertIn('source slice outside placed.bin', src)


if __name__ == "__main__":
    unittest.main()
