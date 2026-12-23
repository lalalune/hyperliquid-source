"""Tests for node #115's decimal-index group ratio (tools/decimal_index_group_ratio_115.py).

Pytest-style, with a plain-python __main__ runner (pytest is not
installed on this VM), matching the style of the neighbouring
test_decimal_keyed_group_sum_115.py.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from decimal_index_group_ratio_115 import (
    U64_MAX,
    format_result,
    group_ratio,
    indexed_group_ratio,
    parse_decimal_u64,
)
import decimal_index_group_ratio_115 as _mod0545


def test_parse_basic():
    assert parse_decimal_u64(b"42") == (True, 42, b"")


def test_parse_leading_zeros():
    assert parse_decimal_u64(b"0007") == (True, 7, b"")


def test_parse_empty_and_nondigit():
    assert parse_decimal_u64(b"") == (False, 0, b"")
    assert parse_decimal_u64(b"abc") == (False, 0, b"abc")
    assert parse_decimal_u64(b"12x") == (True, 12, b"x")


def test_parse_max_u64_and_overflow():
    assert parse_decimal_u64(b"18446744073709551615") == (
        True, U64_MAX, b"",
    )
    assert parse_decimal_u64(b"18446744073709551616") == (
        False, None, b"6",
    )
    assert parse_decimal_u64(b"99999999999999999999") == (
        False, None, b"9",
    )


def test_ratio_simple():
    # One element: numerator 3 + 2 = 5, divisor 10 -> 0.5.
    assert group_ratio([(10, 3, 2)]) == 0.5
    # Two elements: numerator (1 + 2) + (4 + 3) = 10, divisor 4 + 6 = 10.
    assert group_ratio([(4, 1, 2), (6, 4, 3)]) == 1.0


def test_ratio_empty_and_zero_divisor():
    assert group_ratio([]) == -1.0
    assert group_ratio([(0, 5, 5)]) == -1.0
    # Divisor sum wrapping to zero is also the -1.0 sentinel.
    assert group_ratio([(-1, 5, 5), (1, 7, 7)]) == -1.0


def test_ratio_unsigned_conversion():
    # 0x5f6af2c..0x5f6af87 test the sign bit of each sum and, when it is
    # set, convert (x >> 1) | (x & 1) with cvtsi2sd and double it, i.e.
    # the full u64 value rounded to binary64. Numerator here is
    # (-10 + 2) mod 2**64 = 2**64 - 8, which rounds to 2**64; divisor 4.
    assert group_ratio([(4, -10, 2)]) == 2.0 ** 62
    # Numerator 2**63 - 1 (rounds to 2**63) over divisor 1.
    assert group_ratio([(1, (1 << 63) - 1, 0)]) == 2.0 ** 63
    # Numerator exactly 2**63 (sign bit set) over divisor 1.
    assert group_ratio([(1, -(1 << 63), 0)]) == 2.0 ** 63
    # The 64-bit sum of f90 + f98 may itself cross 2**63.
    assert group_ratio([(1, (1 << 63) - 1, 1)]) == 2.0 ** 63
    # Numerator u64::MAX (rounds to 2**64) over divisor 1.
    assert group_ratio([(1, -1, 0)]) == 2.0 ** 64
    # Divisor 2**63 - 1 (rounds to 2**63), 2**63 and u64::MAX (2**64).
    assert group_ratio([((1 << 63) - 1, 1, 0)]) == 2.0 ** -63
    assert group_ratio([(-(1 << 63), 1, 0)]) == 2.0 ** -63
    assert group_ratio([(-1, 1, 0)]) == 2.0 ** -64
    # Both sums at u64::MAX give exactly 1.0.
    assert group_ratio([(-1, -1, 0)]) == 1.0
    # Numerator wrapping to zero with a nonzero divisor is 0.0, not -1.0.
    assert group_ratio([(1, -1, 0), (1, 1, 0)]) == 0.0


def test_end_to_end():
    groups = [[(10, 3, 2)], [(4, 1, 1)], []]
    assert indexed_group_ratio(b"0", 3, groups) == (True, 0.5)
    assert indexed_group_ratio(b"1", 3, groups) == (True, 0.5)
    assert indexed_group_ratio(b"2", 3, groups) == (True, -1.0)


def test_bound_edge_and_failures():
    groups = [[(10, 3, 2)], [(4, 1, 1)]]
    # Parsed == bound fails (jae); parsed == bound - 1 succeeds.
    assert indexed_group_ratio(b"2", 2, groups) == (False, None)
    assert indexed_group_ratio(b"1", 2, groups) == (True, 0.5)
    # The bound is a signed 32-bit field sign-extended for the
    # unsigned compare: bits above bit 31 are not part of it, so
    # 2**32 + 2 is the bound 2, and the raw dword 0xffffffff is
    # -1, whose sign-extension admits index 1.
    assert indexed_group_ratio(b"2", (1 << 32) + 2, groups) == (False, None)
    assert indexed_group_ratio(b"1", (1 << 32) + 2, groups) == (True, 0.5)
    assert indexed_group_ratio(b"1", 0xFFFFFFFF, groups) == (True, 0.5)
    # Trailing garbage and parse failure leave the output untouched.
    assert indexed_group_ratio(b"0x", 2, groups) == (False, None)
    assert indexed_group_ratio(b"", 2, groups) == (False, None)


def test_format_result():
    groups = [[(10, 3, 2)], []]
    assert format_result(b"0", 2, groups) == "0.500000"
    assert format_result(b"1", 2, groups) == "-1.000000"
    assert format_result(b"0x", 2, groups) is None
    assert format_result(b"2", 2, groups) is None
    # A set sign bit converts as unsigned, so "%f" prints 2**62.
    assert format_result(b"0", 1, [[(4, -10, 2)]]) == (
        "4611686018427387904.000000"
    )



def test_unread_bound_and_groups_on_failure_paths():
    # Parse failure and trailing garbage return False before the
    # bound or the group array is read.
    assert indexed_group_ratio(b"x", None, None) == (False, None)
    assert indexed_group_ratio(b"1x", None, None) == (False, None)
    assert format_result(b"", None, None) is None
    # A bound failure returns False before the array is indexed,
    # so groups is still unread there.
    assert indexed_group_ratio(b"2", 2, None) == (False, None)
    # The guards still fire on the paths that do read the values.
    try:
        indexed_group_ratio(b"0", None, [])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for missing bound")


def test_missing_groups_guard():
    try:
        indexed_group_ratio(b"0", 1, None)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


class _SpellingInt(int):
    """An int subclass whose arithmetic spells a different value."""

    def __add__(self, other):
        return int.__add__(self, other) + 100

    def __and__(self, other):
        return int.__and__(self, other) + 1


def _assert_raises(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError("expected %s from %r" % (error.__name__, fn))


def test_parse_rejects_non_bytes_text():
    # The modelled view is bytes; a str used to die with a raw
    # TypeError from byte arithmetic, and a list of ints used to
    # parse successfully with a list as the unconsumed rest.
    _assert_raises(TypeError, parse_decimal_u64, "42")
    _assert_raises(TypeError, parse_decimal_u64, [49, 50])
    _assert_raises(TypeError, parse_decimal_u64, None)
    _assert_raises(TypeError, indexed_group_ratio, "0", 1, [[(1, 1, 0)]])
    # Bytes-like views still parse, and rest is always bytes.
    assert parse_decimal_u64(bytearray(b"42x")) == (True, 42, b"x")
    assert parse_decimal_u64(memoryview(b"")) == (False, 0, b"")
    # A bytes subclass substitutes its digits through
    # __bytes__, and a memoryview over wider elements
    # reinterprets its storage as digit bytes; neither is
    # the byte view the parser reads.
    import array
    class EvilBytes(bytes):
        def __bytes__(self):
            return b"999"
    _assert_raises(TypeError, parse_decimal_u64, EvilBytes(b"1"))
    _assert_raises(TypeError, parse_decimal_u64,
                   memoryview(array.array("H", [0x3231])))
    _assert_raises(TypeError, parse_decimal_u64,
                   memoryview(b"1x2x")[::2])
    # A multi-dimensional view is not the one-dimensional byte
    # view either: bytes() flattens memoryview(b"1234") cast to
    # shape [2, 2] into b"1234", so the parser used to accept
    # (and a 0-d view likewise) digit text never supplied as
    # one view, as the sibling decimal-index group-count model
    # already refuses.
    _assert_raises(TypeError, parse_decimal_u64,
                   memoryview(b"1234").cast("B", [2, 2]))
    _assert_raises(TypeError, parse_decimal_u64,
                   memoryview(b"7").cast("B", []))
    assert parse_decimal_u64(memoryview(b"42")) == (True, 42, b"")


def test_bound_must_be_exact_int():
    groups = [[(10, 3, 2)]]
    # True used to be read as the bound 1; a float died with a raw
    # TypeError from the mask; a subclass could spell another bound.
    _assert_raises(ValueError, indexed_group_ratio, b"0", True, groups)
    _assert_raises(ValueError, indexed_group_ratio, b"0", 1.0, groups)
    _assert_raises(
        ValueError, indexed_group_ratio, b"0", _SpellingInt(1), groups,
    )
    # The failure paths still leave bound/groups unread, even when
    # they would not pass the exact-input guards.
    assert indexed_group_ratio(b"x", True, None) == (False, None)
    assert indexed_group_ratio(b"2", 2, {"not": "groups"}) == (False, None)


def test_element_fields_must_be_exact_ints():
    # Bool fields used to count as 1, float fields died with a raw
    # TypeError from the wrapping mask, and a subclass field could
    # spell a different sum than its face value.
    _assert_raises(ValueError, group_ratio, [(True, 1, 0)])
    _assert_raises(ValueError, group_ratio, [(1, 1.0, 0)])
    _assert_raises(ValueError, group_ratio, [(1, 0, _SpellingInt(0))])
    _assert_raises(ValueError, group_ratio, ["abc"])
    _assert_raises(ValueError, group_ratio, [(1, 2)])
    _assert_raises(ValueError, group_ratio, {"f10": 1})
    _assert_raises(
        ValueError, indexed_group_ratio, b"0", 1, {"not": "groups"},
    )
    # Exact triples, as lists or tuples, still compute.
    assert group_ratio([[10, 3, 2]]) == 0.5
    assert group_ratio(((10, 3, 2),)) == 0.5


def test_element_fields_must_be_signed_64_bit_values():
    # Each element field is a signed 64-bit value. Out-of-range
    # values used to alias through the wrapping sums onto honest
    # in-range fields: f10 = 2**64 read as a zero divisor (the
    # -1.0 sentinel), f10 = 2**64 + 4 as 4, f90 = 2**64 + 5 as 5,
    # f98 = -2**63 - 1 as 2**63 - 1, f10 = 2**63 as -2**63.
    _assert_raises(ValueError, group_ratio, [(1 << 64, 5, 5)])
    _assert_raises(ValueError, group_ratio, [((1 << 64) + 4, 3, 2)])
    _assert_raises(ValueError, group_ratio, [(10, (1 << 64) + 5, 0)])
    _assert_raises(ValueError, group_ratio, [(1, 0, -(1 << 63) - 1)])
    _assert_raises(ValueError, group_ratio, [(1 << 63, 1, 0)])
    _assert_raises(ValueError, group_ratio, [(1, (1 << 64) + (1 << 63), 0)])
    _assert_raises(
        ValueError, indexed_group_ratio, b"0", 1,
        [[((1 << 64) + 4, 3, 2)]],
    )
    # The signed 64-bit boundaries themselves still compute, and
    # in-range sums still wrap at 64 bits.
    assert group_ratio([((1 << 63) - 1, 1, 0)]) == 2.0 ** -63
    assert group_ratio([(-(1 << 63), 1, 0)]) == 2.0 ** -63
    assert group_ratio([(1, (1 << 63) - 1, 1)]) == 2.0 ** 63
    assert group_ratio([(-1, 5, 5), (1, 7, 7)]) == -1.0
    # An unselected group's fields stay unread, as do all fields
    # on the parse and bound failure paths.
    groups = [[(10, 3, 2)], [(1 << 64, 5, 5)]]
    assert indexed_group_ratio(b"0", 2, groups) == (True, 0.5)
    assert indexed_group_ratio(b"x", 2, groups) == (False, None)
    assert indexed_group_ratio(b"2", 2, groups) == (False, None)


def test_packet_checks():
    packet = Path(__file__).resolve().parents[1] / "research" / \
        "work-items" / "RE-001-decimal-index-group-ratio-115"
    records = (packet / "records.json").read_text()
    assert "0x5eed240" in records
    assert "0x5f6aed0" in records
    assert "0x61d0df0" in records
    assert "mnemonic" not in records
    assert (packet / "function_0x5eed240.txt").read_text()
    assert (packet / "function_0x5f6aed0.txt").read_text()
    assert (packet / "function_0x61d0df0.txt").read_text()
    assert (packet / "verify.py").read_text()
    assert (packet / "MANIFEST.sha256").read_text()



def test_pinned_constants_refused_0545():
    # OVERFLOW_THRESHOLD rebound let an index past
    # u64 parse as in range (or refused the max),
    # I64_MIN/I64_MAX rebound admitted a field no
    # signed 64-bit slot can spell, and a narrowed
    # U64_MAX wrapped the bound compare and the
    # numerator/divisor sums at another width.
    names = ('U64_MAX', 'I64_MIN', 'I64_MAX',
             'OVERFLOW_THRESHOLD')
    saved = {name: getattr(_mod0545, name) for name in names}
    try:
        for field in names:
            setattr(_mod0545, field, 0)
            try:
                parse_decimal_u64(b"18446744073709551615")
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0545, field, saved[field])
        del _mod0545.OVERFLOW_THRESHOLD
        try:
            group_ratio([(10, 3, 2)])
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError(
                "deleted OVERFLOW_THRESHOLD accepted")
    finally:
        for name, value in saved.items():
            setattr(_mod0545, name, value)
    assert parse_decimal_u64(b"18446744073709551615") == (
        True, U64_MAX, b"")
    assert parse_decimal_u64(b"18446744073709551616") == (
        False, None, b"6")
    assert group_ratio([(10, 3, 2)]) == 0.5
    assert indexed_group_ratio(b"0", 1, [[(10, 3, 2)]]) == (
        True, 0.5)
    assert format_result(b"0", 1, [[(10, 3, 2)]]) == "0.500000"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d model tests pass" % len(tests))
