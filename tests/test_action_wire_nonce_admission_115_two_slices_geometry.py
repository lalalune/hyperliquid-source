import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from action_wire_nonce_admission_115 import two_slices  # noqa: E402


class TwoSlicesGeometryTests(unittest.TestCase):
    def test_length_past_capacity_refused(self):
        for args in [(4, 0, 6), (4, 3, 5), (0, 0, 1)]:
            with self.assertRaises(ValueError):
                two_slices(*args)

    def test_head_outside_ring_refused(self):
        for args in [(4, 5, 2), (4, 4, 1), (4, -1, 2), (4, True, 1),
                     (4, 0, -1)]:
            with self.assertRaises(ValueError):
                two_slices(*args)

    def test_well_formed_slices_unchanged(self):
        self.assertEqual(two_slices(4, 3, 2), (3, 4, 0, 1))
        self.assertEqual(two_slices(4, 1, 2), (1, 3, 0, 0))
        self.assertEqual(two_slices(4, 2, 0), (2, 0, 0, 0))
        self.assertEqual(two_slices(0, 0, 0), (0, 0, 0, 0))


if __name__ == '__main__':
    unittest.main()
