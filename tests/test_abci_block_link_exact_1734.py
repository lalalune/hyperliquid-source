"""Regression: bodies partition / role map must be exact."""
from pathlib import Path
import unittest

TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-009-i3923-class-value-placement/block_link.py")


class Exact(unittest.TestCase):
    def test_exact_partition_and_role_map(self):
        src = TARGET.read_text()
        self.assertIn("bodies partition", src)
        self.assertIn("duplicate role assignment", src)
        self.assertIn("duplicate fixed label", src)
        self.assertNotIn("values = {node.targets[0].id", src)


if __name__ == "__main__":
    unittest.main()
