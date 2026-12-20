"""Exact-u8 guards for the db-hub byte-key local scan (node #115).

The scan models a byte-key lookup: the query, every key, and the
pinned continue-comparison operand are native bytes.  Bool/float
spellings (True, 1.0), int subclasses, and non-list key containers
must refuse instead of aliasing a byte or crashing raw.  No
materialized binary is needed: the continue operand pinned by
test_db_hub_key_static.py is 1 (skip keys below the query).
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import db_hub_key_static as subject

PARAMS = {'continue_comparison': 1}


class ExactU8Tests(unittest.TestCase):
    def test_exact_bytes_still_scan(self):
        self.assertEqual(subject.local_scan(PARAMS, [1, 5], 5),
                         {'index': 1, 'equal': True})
        self.assertEqual(subject.local_scan(PARAMS, [0, 127, 128, 255], 128),
                         {'index': 2, 'equal': True})
        self.assertEqual(subject.local_scan(PARAMS, [], 7),
                         {'index': 0, 'equal': False})
        self.assertEqual(subject.local_scan(PARAMS, [0, 255], 256 - 1),
                         {'index': 1, 'equal': True})

    def test_bool_float_and_subclass_bytes_refused(self):
        class Byte(int):
            pass

        for bad in [True, False, 1.0, Byte(1)]:
            with self.assertRaises(ValueError):
                subject.local_scan(PARAMS, [1, 5], bad)
            with self.assertRaises(ValueError):
                subject.local_scan(PARAMS, [bad, 5], 1)
            with self.assertRaises(ValueError):
                subject.local_scan({'continue_comparison': bad}, [1, 5], 5)

    def test_wide_and_negative_bytes_refused(self):
        for bad in [-1, 256]:
            with self.assertRaises(ValueError):
                subject.local_scan(PARAMS, [1], bad)
            with self.assertRaises(ValueError):
                subject.local_scan(PARAMS, [bad], 1)
            with self.assertRaises(ValueError):
                subject.local_scan({'continue_comparison': bad}, [1], 1)

    def test_non_list_keys_and_non_dict_parameters_refused(self):
        for bad_keys in [b'\x01\x05', '15', (1, 5), {1: 5}, {1, 5}]:
            with self.assertRaises(ValueError):
                subject.local_scan(PARAMS, bad_keys, 1)
        with self.assertRaises(ValueError):
            subject.local_scan([('continue_comparison', 1)], [1, 5], 5)

    def test_missing_continue_operand_refused_not_keyerror(self):
        with self.assertRaisesRegex(ValueError, 'missing continue_comparison'):
            subject.local_scan({}, [1, 5], 5)
        with self.assertRaisesRegex(ValueError, 'missing continue_comparison'):
            subject.local_scan({'root_offset': 0x62}, [1], 1)
        # Still unread when the key list is empty.
        self.assertEqual(subject.local_scan({}, [], 7),
                         {'index': 0, 'equal': False})

    def test_empty_keys_never_read_parameters(self):
        self.assertEqual(subject.local_scan(None, [], 7),
                         {'index': 0, 'equal': False})


if __name__ == '__main__':
    unittest.main()
