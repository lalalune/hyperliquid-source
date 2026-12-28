import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from table_method_static import simulate_write  # noqa: E402


class CapacityBelowLengthTests(unittest.TestCase):
    def test_capacity_below_length_refused_without_events(self):
        for capacity, length, source in [(2, 5, 1), (2, 5, 0), (0, 1, 0)]:
            events = []
            with self.assertRaises(ValueError):
                simulate_write(capacity, length, source, events)
            self.assertEqual(events, [])

    def test_negative_and_bool_lengths_refused(self):
        for args in [(64, 10, -1), (-1, 0, 1), (64, True, 1)]:
            with self.assertRaises(ValueError):
                simulate_write(*args, [])

    def test_well_formed_writes_unchanged(self):
        events = []
        self.assertEqual(simulate_write(64, 10, 5, events), (0, 15, 5))
        self.assertEqual(events, [('copy', 10, 5)])
        events = []
        self.assertEqual(simulate_write(4, 4, 1, events), (0, 5, 1))
        self.assertEqual(events, [('grow', 4, 1), ('copy', 4, 1)])


if __name__ == '__main__':
    unittest.main()
