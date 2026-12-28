import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from book_order_unlink_static import unlink_order  # noqa: E402


def fresh_order():
    raw = bytearray(0x110)
    raw[0:8] = (4).to_bytes(8, 'little')
    raw[0xb0] = 4
    return raw


class EventPastCapacityTests(unittest.TestCase):
    def run_unlink(self, event_len, event_cap):
        elements = [fresh_order()]
        counter, head, quantity = [2], [9], [100]
        kind, _detail = unlink_order(
            elements, counter, head, 0, 8, quantity, None,
            event_len, event_cap)
        return kind, elements, counter, head, quantity

    def test_event_length_past_capacity_is_full(self):
        for event_len, event_cap in [(3, 3), (4, 3), (5, 3)]:
            kind, _e, _c, _h, quantity = self.run_unlink(
                event_len, event_cap)
            self.assertEqual(kind, 'event_full')
            self.assertEqual(quantity[0], 100)

    def test_negative_event_geometry_refused_before_mutation(self):
        elements = [fresh_order()]
        counter, head, quantity = [2], [9], [100]
        with self.assertRaises(ValueError):
            unlink_order(elements, counter, head, 0, 8, quantity,
                         None, -1, 4)
        self.assertEqual(int.from_bytes(elements[0][0:8], 'little'), 4)
        self.assertEqual(counter[0], 2)
        self.assertEqual(head[0], 9)

    def test_spare_capacity_unchanged(self):
        kind, _e, _c, _h, _q = self.run_unlink(0, 4)
        self.assertEqual(kind, 'returned')


if __name__ == '__main__':
    unittest.main()
