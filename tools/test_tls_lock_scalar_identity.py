#!/usr/bin/env python3
"""Truncated record/key bytes must not compare identical."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import tls_lock_id_static as mod

LAYOUT = {'fields': [{'record_offset': 24, 'input_offset': 24, 'width': 8},
                     {'record_offset': 16, 'input_offset': 16, 'width': 4},
                     {'record_offset': 8, 'input_offset': 8, 'width': 8}]}

class ScalarIdentity(unittest.TestCase):
    def test_truncated_both_sides_not_identical(self):
        short = bytes(range(16))
        self.assertFalse(mod.scalar_identity(LAYOUT, short, bytes(short)))
    def test_empty_fields_refused(self):
        with self.assertRaises(ValueError):
            mod.scalar_identity({'fields': []}, b'\0' * 32, b'\0' * 32)
    def test_full_match_still_identical(self):
        full = bytes(range(32))
        self.assertTrue(mod.scalar_identity(LAYOUT, full, bytes(full)))
        other = bytearray(full); other[24] ^= 1
        self.assertFalse(mod.scalar_identity(LAYOUT, full, bytes(other)))

if __name__ == '__main__':
    unittest.main()
