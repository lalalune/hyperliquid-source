import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from canonical_lea_sites_115 import (  # noqa: E402
    resolver_fast_path, scaled_add)


class ScaledAddI64WidthTest(unittest.TestCase):
    def test_wide_spelling_wraps_to_zero(self):
        # The +0x40 qword spelled 2**64 is 0.
        self.assertEqual(scaled_add(1 << 64), 0)
        self.assertEqual(scaled_add(-(1 << 64)), 0)

    def test_bit63_is_the_sign(self):
        # 2**63 spelled as an i64 qword is -2**63.
        self.assertEqual(scaled_add(1 << 63), scaled_add(-(1 << 63)))
        self.assertEqual(scaled_add(1 << 63), -9223372036854)

    def test_wide_negative_spelling(self):
        # 2**64 - 2**40 is the i64 -2**40.
        self.assertEqual(scaled_add((1 << 64) - (1 << 40)), -1099511)

    def test_in_width_unchanged(self):
        self.assertEqual(scaled_add(0), 0)
        self.assertEqual(scaled_add(1), 0)
        self.assertEqual(scaled_add(-1), 0)
        self.assertEqual(scaled_add(2 ** 40), 1099511)
        self.assertEqual(scaled_add(-(2 ** 40)), -1099511)
        self.assertEqual(scaled_add(123456789), 123)

    def test_non_exact_int_refused(self):
        for bad in (True, 1.5, "1", None):
            with self.assertRaises(ValueError):
                scaled_add(bad)


class ResolverFastPathWidthTest(unittest.TestCase):
    def test_minus_one_is_the_sentinel(self):
        # 0x5f074fe: cmp $0xffffffffffffffff,%rax on *(owner+0xcb8).
        self.assertIs(resolver_fast_path({"cb8": -1}), False)
        self.assertIs(resolver_fast_path({"cb8": (1 << 64) - 1}), False)

    def test_other_values_return_at_once(self):
        for cb8 in (0, 5, (1 << 64) - 2, -2):
            self.assertIs(resolver_fast_path({"cb8": cb8}), True)


if __name__ == "__main__":
    unittest.main()
