"""Tests for node #115's decimal-keyed group sum (tools/decimal_keyed_group_sum_115.py).

Pytest-style, with a plain-python __main__ runner (pytest is not
installed on this VM), matching the style of the neighbouring
test_decimal_index_group_count_115.py.
"""

import sys
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from decimal_keyed_group_sum_115 import (
    U64_MAX,
    format_result,
    keyed_group_sum,
    parse_decimal_u64,
)
import decimal_keyed_group_sum_115 as _mod0545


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


def test_sum_single_match():
    groups = [[(7, 10), (8, 20)], [(7, 5)]]
    assert keyed_group_sum(b"7", 2, groups) == (True, 15)


def test_sum_no_match_and_key_above_255():
    groups = [[(7, 10)]]
    assert keyed_group_sum(b"8", 1, groups) == (True, 0)
    # A parsed key above 255 can never equal a byte, but still succeeds.
    assert keyed_group_sum(b"300", 1, groups) == (True, 0)


def test_sum_first_count_groups_only():
    groups = [[(1, 10)], [(1, 20)], [(1, 40)]]
    assert keyed_group_sum(b"1", 2, groups) == (True, 30)


def test_sum_zero_and_negative_count():
    groups = [[(1, 10)]]
    assert keyed_group_sum(b"1", 0, groups) == (True, 0)
    assert keyed_group_sum(b"1", -3, groups) == (True, 0)


def test_sum_empty_group():
    assert keyed_group_sum(b"1", 1, [[]]) == (True, 0)


def test_sum_parse_failure_and_trailing_garbage():
    groups = [[(1, 10)]]
    assert keyed_group_sum(b"", 1, groups) == (False, None)
    assert keyed_group_sum(b"1x", 1, groups) == (False, None)
    assert keyed_group_sum(b"1 ", 1, groups) == (False, None)


def test_sum_wraps_64_bit():
    groups = [[(1, U64_MAX), (1, 2)]]
    assert keyed_group_sum(b"1", 1, groups) == (True, 1)


def test_format_result():
    groups = [[(3, 40), (4, 1)]]
    assert format_result(b"3", 1, groups) == "40"
    assert format_result(b"3x", 1, groups) is None
    assert format_result(b"9", 1, groups) == "0"


def test_count_and_key_byte_read_at_native_width():
    groups = [[(7, 10)], [(7, 20)], [(7, 40)]]
    # count is the signed 32-bit value at [sub + 0x50]: 2**32 + 1
    # reads as 1, and 0x80000000 reads as a negative count.
    assert keyed_group_sum(b"7", 2 ** 32 + 1, groups) == (True, 10)
    assert keyed_group_sum(b"7", 0x80000000, groups) == (True, 0)
    # The element key is the +0xb7 byte: 263 reads as 7, so it
    # matches key 7 and can never match the parsed key 263 (> 255).
    assert keyed_group_sum(b"7", 1, [[(263, 99)]]) == (True, 99)
    assert keyed_group_sum(b"263", 1, [[(263, 99)]]) == (True, 0)


def test_missing_groups_guard():
    try:
        keyed_group_sum(b"1", 1, None)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_parse_failure_before_missing_groups_guard():
    # Parse failure / trailing garbage returns False before the
    # binary reads the group array, so groups=None must not raise
    # on that arm (the count guard already sits after the parse).
    assert keyed_group_sum(b"7x", 1, None) == (False, None)
    assert keyed_group_sum(b"", 1, None) == (False, None)
    assert format_result(b"7x", 1, None) is None
    # A successful parse still requires the groups.
    try:
        keyed_group_sum(b"7", 1, None)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_count_beyond_modelled_groups_guard():
    # The native loop reads the first count groups; a model that
    # supplies fewer groups is missing required values, so it must
    # not silently return the prefix sum.
    try:
        keyed_group_sum(b"7", 2, [[(7, 10)]])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")
    # Parse failure still wins: the binary returns False before it
    # ever reads the groups.
    assert keyed_group_sum(b"7x", 2, [[(7, 10)]]) == (False, None)


def test_exact_int_fields_refuse_bool_and_float():
    # count is the signed 32-bit value at [sub + 0x50], the element
    # key is the +0xb7 byte and the summed value is the +0x10 field:
    # all are exact integers in the binary. bool would alias 1/0
    # (True as count sums one group, True as key_byte matches key 1,
    # True as value adds 1) and float crashes with TypeError in the
    # masking/arithmetic, so both must refuse with ValueError.
    groups = [[(1, 10)]]
    for bad_count in (True, 1.0):
        try:
            keyed_group_sum(b"1", bad_count, groups)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for count")
    for bad_element in ((True, 10), (1.0, 10), (1, True), (1, 10.0)):
        try:
            keyed_group_sum(b"1", 1, [[bad_element]])
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for element")
    # Parse failure still returns False before count is read, and a
    # non-matching element's value is never read, so neither arm
    # refuses on a malformed value it does not consult.
    assert keyed_group_sum(b"1x", True, groups) == (False, None)
    assert keyed_group_sum(b"7", 1, [[(8, True)]]) == (True, 0)

def test_packet_checks():
    packet = Path(__file__).resolve().parents[1] / "research" / \
        "work-items" / "RE-001-decimal-keyed-group-sum-115"
    records = (packet / "records.json").read_text()
    assert "0x5eee310" in records
    assert "0x61d0df0" in records
    assert "mnemonic" not in records
    assert (packet / "function_0x5eee310.txt").read_text()
    assert (packet / "function_0x61d0df0.txt").read_text()
    assert (packet / "verify.py").read_text()
    assert (packet / "MANIFEST.sha256").read_text()


def test_parse_bytes_like_views():
    # The binary parses a byte view (ptr, len): a memoryview over u16
    # storage whose bytes spell "12" parses as 12, not as the u16
    # element value Python iteration would yield.
    view = memoryview(array("H", [0x3231]))
    assert parse_decimal_u64(view) == (True, 12, b"")
    assert keyed_group_sum(view, 1, [[(12, 5)]]) == (True, 5)
    assert parse_decimal_u64(bytearray(b"12x")) == (True, 12, b"x")
    # A non-bytes-like spelling refuses instead of iterating
    # element-wise into a misleading no-digit result.
    for bad in ("12", 12, None, [0x31, 0x32], memoryview(b"1x2x")[::2],
                memoryview(b"42").cast("B", [1, 2]),
                memoryview(b"12").cast("B", [1, 2]),
                memoryview(b"1").cast("B", [])):
        try:
            parse_decimal_u64(bad)
        except TypeError:
            pass
        else:
            raise AssertionError("non-bytes-like accepted: %r" % (bad,))


def test_wide_view_cursor_and_unconsumed_bytes():
    # A single digit and a NUL are distinct bytes in the RocksDB Slice.
    view = memoryview(b"7\0").cast("H")
    assert parse_decimal_u64(view) == (True, 7, b"\0")
    assert keyed_group_sum(view, None, None) == (False, None)
    # The first overflowing digit stays in the slice.
    overflow = memoryview(b"18446744073709551616").cast("I")
    assert parse_decimal_u64(overflow) == (False, None, b"6")
    assert keyed_group_sum(overflow, None, None) == (False, None)



def test_group_and_element_shapes_refused():
    # A two-byte bytes element would unpack to key_byte=1, value=5
    # and sum 5 for key "1"; a two-key dict unpacks to its keys.
    for bad_element in (b"\x01\x05", {1: 0, 5: 0}, [1, 5], (1,)):
        try:
            keyed_group_sum(b"1", 1, [[bad_element]])
        except ValueError:
            pass
        else:
            raise AssertionError(
                "expected ValueError for element %r" % (bad_element,))
    for bad_groups in ({0: [(1, 5)]}, "x", b"x"):
        try:
            keyed_group_sum(b"1", 1, bad_groups)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "expected ValueError for groups %r" % (bad_groups,))
    try:
        keyed_group_sum(b"1", 1, [{(1, 5): 0}])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for dict group")
    # Exact shapes still sum; groups past count stay unread.
    assert keyed_group_sum(b"1", 1, [[(1, 5)], [b"\x01\x09"]]) == (True, 5)
    # Parse failure still returns before any groups shape check.
    assert keyed_group_sum(b"x", 1, "not-groups") == (False, None)

def test_bytes_subclass_key_refused():
    # A bytes/bytearray subclass overriding __bytes__ would make
    # bytes(text) spell a different key than the stored bytes
    # (Evil(b"1") parsed as 999), silently summing for the wrong
    # key byte. Exact buffer types still parse, including a
    # memoryview over wider elements.
    class EvilBytes(bytes):
        def __bytes__(self):
            return b"999"

    class EvilBytearray(bytearray):
        def __bytes__(self):
            return b"7"

    for bad in (EvilBytes(b"1"), EvilBytearray(b"1")):
        for call in (lambda: parse_decimal_u64(bad),
                     lambda: keyed_group_sum(bad, 1, [[(1, 10)]]),
                     lambda: format_result(bad, 1, [[(1, 10)]])):
            try:
                call()
            except TypeError:
                pass
            else:
                raise AssertionError(
                    "bytes subclass accepted: %r" % (bad,))
    assert parse_decimal_u64(b"1") == (True, 1, b"")
    assert parse_decimal_u64(bytearray(b"1")) == (True, 1, b"")
    assert parse_decimal_u64(memoryview(b"1")) == (True, 1, b"")
    assert keyed_group_sum(b"1", 1, [[(1, 10)]]) == (True, 10)



def test_pinned_constants_refused_0545():
    # OVERFLOW_THRESHOLD rebound let a key past u64
    # parse (wrapping onto a matching key byte), and
    # a narrowed U64_MAX wrapped the +0x10 sum at
    # another width than the qword total.
    names = ('U64_MAX', 'OVERFLOW_THRESHOLD')
    saved = {name: getattr(_mod0545, name) for name in names}
    try:
        for field in names:
            setattr(_mod0545, field, 0)
            try:
                keyed_group_sum(b"7", 1, [[(7, 10)]])
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0545, field, saved[field])
        del _mod0545.U64_MAX
        try:
            parse_decimal_u64(b"7")
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted U64_MAX accepted")
    finally:
        for name, value in saved.items():
            setattr(_mod0545, name, value)
    assert parse_decimal_u64(b"18446744073709551615") == (
        True, U64_MAX, b"")
    assert parse_decimal_u64(b"18446744073709551616") == (
        False, None, b"6")
    assert keyed_group_sum(b"7", 2,
                           [[(7, 10), (8, 20)], [(7, 5)]]) == (
        True, 15)
    assert format_result(b"7", 1, [[(7, 10)]]) == "10"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d model tests pass" % len(tests))
