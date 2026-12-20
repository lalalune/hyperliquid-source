#!/usr/bin/env python3
"""Exact-byte controls for error_str_select_static.model.

The leaf reads one discriminant byte through RDI; the model must
refuse non-byte spellings (bool, int subclass, float, str) with its
own ValueError instead of aliasing 0/1 or crashing raw. No pinned
binary is needed: the spec parameters are supplied directly.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import error_str_select_static as mod  # noqa: E402

SPEC = {'parameters': {'length_factor': 3, 'xor_immediate': 1,
                       'length_base': 14, 'zero_pointer': 0x464B54,
                       'nonzero_pointer': 0x464B65}}


class LyingInt(int):
    def __xor__(self, other):
        return 5


class ExactDiscriminant(unittest.TestCase):
    def test_valid_bytes_unchanged(self):
        self.assertEqual(mod.model(SPEC, 0), (0x464B54, 17))
        self.assertEqual(mod.model(SPEC, 1), (0x464B65, 14))
        for b in range(256):
            _, length = mod.model(SPEC, b)
            self.assertEqual(length, 3 * (b ^ 1) + 14)

    def test_non_byte_spellings_refused(self):
        for bad in (True, False, 1.0, 0.0, LyingInt(1), '1', None,
                    -1, 256):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    mod.model(SPEC, bad)


if __name__ == '__main__':
    unittest.main()
