import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tracer_get115 as m


class SetPayloadMapWrapTest(unittest.TestCase):
    def test_already_set_bit_in_wrapped_word_is_unchanged(self):
        # payload_map is a u64 word: -1 and (1 << 64) | 1 both spell a
        # word whose bit 0 is already set, so bts reports no change.
        self.assertEqual(m.set_payload_map(-1, 0),
                         (0xFFFFFFFFFFFFFFFF, False))
        self.assertEqual(m.set_payload_map((1 << 64) | 1, 0), (1, False))
        self.assertEqual(m.set_payload_map(-2, 63),
                         (0xFFFFFFFFFFFFFFFE, False))

    def test_clear_bit_in_wrapped_word_still_changes(self):
        self.assertEqual(m.set_payload_map(1 << 64, 0), (1, True))
        self.assertEqual(m.set_payload_map(0, 0), (1, True))
        self.assertEqual(m.set_payload_map(1, 0), (1, False))


if __name__ == "__main__":
    unittest.main()
