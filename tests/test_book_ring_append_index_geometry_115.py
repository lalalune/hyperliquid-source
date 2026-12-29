import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from book_ring_append_static import append_index


class AppendIndexGeometryTests(unittest.TestCase):
    def test_valid_geometry_matches_modulo(self):
        for capacity in range(1, 64):
            for head in range(capacity):
                for length in range(capacity):
                    self.assertEqual(
                        append_index(head, length, capacity),
                        (head + length) % capacity)

    def test_geometry_outside_ring_refused(self):
        for args in [(0, 0, 0), (8, 1, 8), (0, 8, 8), (9, 9, 8),
                     (-1, 1, 8), (0, -1, 8), (0, 1, -8),
                     (True, 1, 8), (0.0, 1, 8), (0, 1, 8.0),
                     (0, 1, 1 << 64)]:
            with self.assertRaises(ValueError, msg=args):
                append_index(*args)


if __name__ == "__main__":
    unittest.main()
