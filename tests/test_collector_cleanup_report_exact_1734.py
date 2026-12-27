"""Regression: report must pin exact helper sets / one join field."""
from pathlib import Path
import unittest

TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-009-i3923-collector-cleanup-115/verify.py")


class Exact(unittest.TestCase):
    def test_exact_sets(self):
        src = TARGET.read_text()
        self.assertIn('"helper set"', src)
        self.assertIn('"model keys"', src)
        self.assertNotIn("and any(", src)


if __name__ == "__main__":
    unittest.main()
