import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import hl_quantities_ring_map_115 as tool  # noqa: E402


class RingGeometryTests(unittest.TestCase):
    def test_phys_outside_ring_refused(self):
        for args in [(4, 5, 0), (4, 0, 5), (0, 0, 0), (4, -1, 0),
                     (4, 0, -1)]:
            with self.assertRaises(ValueError):
                tool.phys(*args)

    def test_phys_well_formed_unchanged(self):
        self.assertEqual(tool.phys(4, 3, 2), 1)
        self.assertEqual(tool.phys(4, 1, 2), 3)
        self.assertEqual(tool.phys(4, 0, 4), 0)

    def test_search_length_past_capacity_refused(self):
        keys = [10, 20, 30, 40]
        for args in [(4, keys, 0, 6, 10), (4, keys, 5, 2, 10),
                     (0, [], 0, 1, 10), (4, [10, 20], 0, 4, 10),
                     (4, keys, -1, 2, 10)]:
            with self.assertRaises(ValueError):
                tool.search_model(*args)

    def test_search_well_formed_unchanged(self):
        keys = [10, 20, 30, 40]
        self.assertEqual(tool.search_model(4, keys, 2, 4, 10), (0, 2))
        self.assertEqual(tool.search_model(4, keys, 2, 0, 9), (1, 0))
        self.assertEqual(tool.search_model(0, [], 0, 0, 9), (1, 0))


if __name__ == '__main__':
    unittest.main()
