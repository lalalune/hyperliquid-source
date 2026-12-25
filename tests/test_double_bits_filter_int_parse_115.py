#!/usr/bin/env python3
"""Regression tests for node #115 numeric-conversion defects in two tools.

double_accumulation_115.double_to_unsigned_bits accepts an exact int
spelling, but routed it through float: 2**63 + 1 rounded onto 2**63,
2**64 - 1 rounded onto 2**64 and then read as the cvttsd2si
indefinite value (0 after the sign-bit xor), and a magnitude past
the double range crashed raw with OverflowError in isnan/the
subtraction instead of taking the indefinite path.

filter_policy_registrations_115.parse_int reads at signed-dword
width (4294967297 wraps to 1), but int(text) refused a long digit
string outright under Python's int-string digit limit instead of
wrapping it the same way.
"""
import importlib.util
import math
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


double_accumulation = load("double_accumulation_115")
filter_policy = load("filter_policy_registrations_115")

TWO63 = 1 << 63
MASK64 = (1 << 64) - 1


class DoubleToUnsignedBitsIntTest(unittest.TestCase):
    def test_int_spelling_keeps_exact_bits(self):
        convert = double_accumulation.double_to_unsigned_bits
        self.assertEqual(convert(0), 0)
        self.assertEqual(convert(1), 1)
        self.assertEqual(convert(-1), MASK64)
        self.assertEqual(convert(TWO63 - 1), TWO63 - 1)
        self.assertEqual(convert(TWO63), TWO63)
        self.assertEqual(convert(TWO63 + 1), TWO63 + 1)
        self.assertEqual(convert(MASK64), MASK64)
        self.assertEqual(convert(-TWO63), TWO63)

    def test_int_out_of_range_is_indefinite_not_overflow(self):
        convert = double_accumulation.double_to_unsigned_bits
        self.assertEqual(convert(1 << 64), 0)
        self.assertEqual(convert(10 ** 400), 0)
        self.assertEqual(convert(-TWO63 - 1), TWO63)
        self.assertEqual(convert(-(10 ** 400)), TWO63)

    def test_float_path_unchanged(self):
        convert = double_accumulation.double_to_unsigned_bits
        self.assertEqual(convert(1.9), 1)
        self.assertEqual(convert(-1.9), MASK64)
        self.assertEqual(convert(float(TWO63)), TWO63)
        self.assertEqual(convert(math.nan), TWO63)
        self.assertEqual(convert(math.inf), 0)
        self.assertEqual(convert(-math.inf), TWO63)
        with self.assertRaises(ValueError):
            convert(True)
        with self.assertRaises(ValueError):
            convert("1")


class FilterParseIntTest(unittest.TestCase):
    def test_short_spellings_wrap_at_dword_width(self):
        parse = filter_policy.parse_int
        self.assertEqual(parse("0"), 0)
        self.assertEqual(parse("42"), 42)
        self.assertEqual(parse("-42"), -42)
        self.assertEqual(parse("+42"), 42)
        self.assertEqual(parse("2147483647"), 2147483647)
        self.assertEqual(parse("2147483648"), -2147483648)
        self.assertEqual(parse("-2147483648"), -2147483648)
        self.assertEqual(parse("4294967297"), 1)
        self.assertEqual(parse("-4294967297"), -1)

    def test_long_digit_string_wraps_instead_of_refusing(self):
        parse = filter_policy.parse_int
        # 10**5000 mod 2**32, computed independently of int(text).
        expected = pow(10, 5000, 1 << 32)
        if expected >= 1 << 31:
            expected -= 1 << 32
        self.assertEqual(parse("1" + "0" * 5000), expected)
        self.assertEqual(parse("4294967296" + "0" * 5000), 0)
        self.assertEqual(parse("-" + "4294967296" + "0" * 5000), 0)

    def test_bad_spellings_still_refuse(self):
        parse = filter_policy.parse_int
        for text in ("", "+", "-", "1_0", " 1", "1 ", "1.0", "١٢"):
            with self.assertRaises(ValueError, msg=text):
                parse(text)


if __name__ == "__main__":
    unittest.main()
