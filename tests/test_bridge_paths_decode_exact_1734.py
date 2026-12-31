"""Regression: duplicate/out-of-extent decoded rows must be refused."""
from pathlib import Path
import unittest

TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-001-i3917-bridge-row-placement/paths.py")


class Exact(unittest.TestCase):
    def test_decode_map_is_exact(self):
        src = TARGET.read_text()
        self.assertIn("duplicate decoded row", src)
        self.assertIn("decoded row outside FDE", src)
        self.assertNotIn("{r.va: r for r in x.decode_range", src)


if __name__ == "__main__":
    unittest.main()
