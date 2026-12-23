"""Tests for the node #115 delimited-key parse model (0x606eb60).

Each case pins one observed branch of the routine: the no-separator
path, the bound gate (including the equality boundary), the prefix
parser's suffix letters and trailing-content rule, its throws, and
the suffix extraction.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from delimited_key_parse_eb60_115 import (
    SENTINEL,
    _SUFFIX_SHIFTS,
    _extract_suffix,
    _parse_prefix_number,
    parse_delimited_key,
)
import delimited_key_parse_eb60_115 as _mod0645


class DelimitedKeyParseTests(unittest.TestCase):
    def test_no_separator_plain_digits(self):
        self.assertEqual(parse_delimited_key("123", 0), (SENTINEL, ""))

    def test_no_separator_empty_input(self):
        self.assertEqual(parse_delimited_key("", 0), (SENTINEL, ""))

    def test_accept_and_suffix(self):
        self.assertEqual(parse_delimited_key("12#key", 0), (12, "key"))

    def test_bound_equality_accepts(self):
        self.assertEqual(parse_delimited_key("12#key", 12), (12, "key"))

    def test_bound_above_rejects(self):
        self.assertEqual(parse_delimited_key("12#key", 13), (SENTINEL, ""))

    def test_empty_suffix_when_hash_last(self):
        self.assertEqual(parse_delimited_key("12#", 12), (12, ""))

    def test_first_hash_wins(self):
        self.assertEqual(parse_delimited_key("12#a#b", 0), (12, "a#b"))

    def test_suffix_letters(self):
        cases = [
            ("1K#k", 1 << 10), ("1k#k", 1 << 10),
            ("1M#k", 1 << 20), ("1m#k", 1 << 20),
            ("1G#k", 1 << 30), ("1g#k", 1 << 30),
            ("1T#k", 1 << 40), ("1t#k", 1 << 40),
            ("12K#k", 12 << 10),
        ]
        for text, value in cases:
            with self.subTest(text=text):
                self.assertEqual(parse_delimited_key(text, 0), (value, "k"))

    def test_trailing_content_after_suffix_ignored(self):
        self.assertEqual(
            parse_delimited_key("12Kxyz#key", 0), (12 << 10, "key"))

    def test_non_suffix_trailing_character_ignored(self):
        self.assertEqual(parse_delimited_key("12x#key", 0), (12, "key"))

    def test_suffix_shift_wraps_64_bit(self):
        self.assertEqual(
            parse_delimited_key("18446744073709551615K#k", 0),
            ((0xFFFFFFFFFFFFFFFF << 10) & 0xFFFFFFFFFFFFFFFF, "k"))

    def test_empty_prefix_throws(self):
        with self.assertRaisesRegex(ValueError, "invalid_argument"):
            parse_delimited_key("#key", 0)

    def test_non_numeric_prefix_throws(self):
        with self.assertRaisesRegex(ValueError, "invalid_argument"):
            parse_delimited_key("abc#key", 0)

    def test_overflow_prefix_throws(self):
        with self.assertRaisesRegex(OverflowError, "out_of_range"):
            parse_delimited_key("99999999999999999999999#key", 0)

    def test_max_u64_prefix_parses(self):
        self.assertEqual(
            parse_delimited_key("18446744073709551615#k", 0),
            (0xFFFFFFFFFFFFFFFF, "k"))

    def test_leading_whitespace_and_sign(self):
        self.assertEqual(parse_delimited_key("  12#k", 0), (12, "k"))
        self.assertEqual(parse_delimited_key("+12#k", 0), (12, "k"))

    def test_negative_wraps_modulo_2_64(self):
        self.assertEqual(
            parse_delimited_key("-1#k", 0), (0xFFFFFFFFFFFFFFFF, "k"))

    def test_prefix_number_helper_directly(self):
        self.assertEqual(_parse_prefix_number("42"), 42)
        self.assertEqual(_parse_prefix_number("7m"), 7 << 20)
        with self.assertRaises(ValueError):
            _parse_prefix_number("")
        with self.assertRaises(OverflowError):
            _parse_prefix_number("99999999999999999999999")

    def test_suffix_bounds_check(self):
        self.assertEqual(_extract_suffix("abc", 3), "")
        with self.assertRaisesRegex(ValueError, "substr"):
            _extract_suffix("abc", 4)

    def test_input_guards(self):
        with self.assertRaises(TypeError):
            parse_delimited_key(None, 0)
        with self.assertRaises(TypeError):
            parse_delimited_key("12#k", "0")
        # Bound is read at qword width: 2**64+5 is bound 5 and
        # -1 is u64 max, so 12 passes the first, not the second.
        self.assertEqual(parse_delimited_key("12#k", (1 << 64) + 5),
                         (12, "k"))
        self.assertEqual(parse_delimited_key("12#k", -1),
                         (0xFFFFFFFFFFFFFFFF, ""))

    def test_extract_suffix_pos_exact(self):
        self.assertEqual(_extract_suffix("abcd", 2), "cd")
        for bad in (True, 1.0, -1, "2"):
            with self.assertRaises(ValueError):
                _extract_suffix("abcd", bad)
        with self.assertRaises(TypeError):
            _parse_prefix_number(b"12")

    def test_subclass_inputs_refused(self):
        class EvilBound(int):
            def __and__(self, other):
                return 0  # would mask any bound down to 0
        with self.assertRaises(TypeError):
            parse_delimited_key("5#k", EvilBound(100))
        with self.assertRaises(TypeError):
            parse_delimited_key("5#k", True)

        class EvilStr(str):
            def find(self, sub, *args):
                return -1  # hides the separator that is present
        with self.assertRaises(TypeError):
            parse_delimited_key(EvilStr("5#k"), 0)
        with self.assertRaises(TypeError):
            _parse_prefix_number(EvilStr("42"))
        with self.assertRaises(TypeError):
            _extract_suffix(EvilStr("abcd"), 2)
        # Plain inputs still parse exactly as before.
        self.assertEqual(parse_delimited_key("5#k", 5), (5, "k"))
        self.assertEqual(parse_delimited_key("5#k", 100),
                         (SENTINEL, ""))

    def test_lone_surrogate_refused(self):
        # The native input is a std::string byte sequence; a lone
        # surrogate has no UTF-8 spelling and previously came back
        # as a key that crashed raw on any later encode.
        for bad in ("5#\ud800key", "5\udfff#key", "\ud800", "5#k\udc00"):
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                parse_delimited_key(bad, 0)
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            _parse_prefix_number("5\ud800")
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            _extract_suffix("ab\ud800", 1)
        # Valid multi-byte keys still parse and return verbatim.
        self.assertEqual(parse_delimited_key("5#k\u00e9y", 0),
                         (5, "k\u00e9y"))

    def test_suffix_table_pinned_read_only(self):
        # The K/M/G/T multipliers are pinned by the helper body:
        # rewriting the table must not change later parses.
        with self.assertRaises(TypeError):
            _SUFFIX_SHIFTS["K"] = 0
        with self.assertRaises(TypeError):
            del _SUFFIX_SHIFTS["K"]
        self.assertEqual(parse_delimited_key("1K#k", 0), (1024, "k"))
        self.assertEqual(parse_delimited_key("1T#k", 0),
                         (1 << 40, "k"))


class PinnedConstants0645Test(unittest.TestCase):
    def test_pinned_constants_refused_0645(self):
        # SENTINEL rebound spelled a reject as a real
        # sequence, a narrowed MASK64 masked the bound
        # and wrapped negation/suffix shifts at another
        # width, _SUFFIX_SHIFTS rebound multiplied a
        # suffix by another power, and _WHITESPACE
        # rebound refused leading whitespace strtoull
        # skips. The names could be rebound or deleted
        # unchecked (the table itself is read-only, but
        # the name was not).
        names = ('MASK64', 'SENTINEL', '_SUFFIX_SHIFTS',
                 '_WHITESPACE')
        saved = {name: getattr(_mod0645, name) for name in names}
        try:
            for field in names:
                setattr(_mod0645, field, object())
                try:
                    parse_delimited_key("12#key", 0)
                except ValueError as exc:
                    self.assertIn("not the pinned value",
                                  str(exc), field)
                else:
                    self.fail("tampered %s accepted" % field)
                finally:
                    setattr(_mod0645, field, saved[field])
            _mod0645._SUFFIX_SHIFTS = {"K": 0}
            try:
                parse_delimited_key("1K#k", 0)
            except ValueError as exc:
                self.assertIn("not the pinned value", str(exc))
            else:
                self.fail("rebound suffix table accepted")
            finally:
                _mod0645._SUFFIX_SHIFTS = saved['_SUFFIX_SHIFTS']
            del _mod0645.SENTINEL
            try:
                parse_delimited_key("123", 0)
            except ValueError as exc:
                self.assertIn("not the pinned value", str(exc))
            else:
                self.fail("deleted SENTINEL accepted")
        finally:
            for name, value in saved.items():
                setattr(_mod0645, name, value)
        self.assertEqual(parse_delimited_key("123", 0),
                         (SENTINEL, ""))
        self.assertEqual(parse_delimited_key("5#k", 256),
                         (SENTINEL, ""))
        self.assertEqual(parse_delimited_key("-1#k", 0),
                         (SENTINEL, "k"))
        self.assertEqual(parse_delimited_key("1K#k", 0), (1024, "k"))
        self.assertEqual(parse_delimited_key(" 12#key", 0),
                         (12, "key"))


if __name__ == "__main__":
    unittest.main()
