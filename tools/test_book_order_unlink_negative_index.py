#!/usr/bin/env python3
"""A negative index is past-the-end (vacant), not the last element."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import book_order_unlink_static as mod

def element(tag):
    buf = bytearray(0x110)
    buf[0:8] = tag.to_bytes(8, 'little')
    return buf

class NegativeIndex(unittest.TestCase):
    def test_negative_index_is_vacant_and_mutates_nothing(self):
        elements = [element(0), element(0)]
        counter, head, quantity = [2], [7], [0]
        result = mod.unlink_order(elements, counter, head, -1, 0, quantity, None, 0, 1)
        self.assertEqual(result, ('vacant', {}))
        self.assertEqual(counter, [2])
        self.assertEqual(head, [7])
        self.assertEqual(int.from_bytes(elements[-1][0:8], 'little'), 0)
    def test_past_end_still_vacant(self):
        elements = [element(0)]
        result = mod.unlink_order(elements, [1], [7], 1, 0, [0], None, 0, 1)
        self.assertEqual(result, ('vacant', {}))

if __name__ == '__main__':
    unittest.main()
