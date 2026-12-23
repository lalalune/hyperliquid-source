"""Tests for the node #115 decimal-index group-count model.

Run with pytest, or directly with plain python3 (no pytest installed
on this VM): ``python3 tests/test_decimal_index_group_count_115.py``
prints ``N tests passed`` on success.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from decimal_index_group_count_115 import (  # noqa: E402
    decimal_index_group_count,
    parse_decimal_u64,
)
import decimal_index_group_count_115 as _mod0615

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-decimal-index-group-count-115"

GROUPS = [(1000, 1000 + 8 * 3), (2000, 2000 + 8 * 5), (3000, 3000)]


def test_parse_plain_index():
    assert parse_decimal_u64(b"42") == (True, 42, b"")


def test_parse_leading_zeros():
    assert parse_decimal_u64(b"007") == (True, 7, b"")


def test_parse_max_u64():
    assert parse_decimal_u64(b"18446744073709551615") == (
        True,
        18446744073709551615,
        b"",
    )


def test_parse_overflow_rejects():
    ok, value, rest = parse_decimal_u64(b"18446744073709551616")
    assert ok is False and value is None and rest == b"6"


def test_parse_overflow_threshold_digit():
    ok, value, rest = parse_decimal_u64(b"184467440737095516150")
    assert ok is False and value is None


def test_parse_empty_and_nondigit_fail():
    assert parse_decimal_u64(b"") == (False, 0, b"")
    assert parse_decimal_u64(b"x") == (False, 0, b"x")


def test_parse_trailing_garbage_left_as_rest():
    assert parse_decimal_u64(b"12x") == (True, 12, b"x")


def test_caller_formats_indexed_group_count():
    assert decimal_index_group_count(10, GROUPS, b"1") == (True, "5")


def test_caller_zero_index_and_empty_group():
    assert decimal_index_group_count(10, GROUPS, b"0") == (True, "3")
    assert decimal_index_group_count(10, GROUPS, b"2") == (True, "0")


def test_caller_at_or_above_bound_fails_unchanged():
    assert decimal_index_group_count(2, GROUPS, b"2") == (False, None)
    assert decimal_index_group_count(2, GROUPS, b"9") == (False, None)


def test_caller_trailing_garbage_and_parse_failure_fail():
    assert decimal_index_group_count(10, GROUPS, b"1x") == (False, None)
    assert decimal_index_group_count(10, GROUPS, b"") == (False, None)
    assert decimal_index_group_count(10, GROUPS, b"18446744073709551616") == (
        False,
        None,
    )


def test_caller_odd_byte_span_refused():
    # A span of 28 bytes is no whole number of 8-byte elements:
    # the shift used to floor it onto the honest span 24.
    groups = [(500, 500 + 8 * 3 + 4)]
    try:
        decimal_index_group_count(10, groups, b"0")
    except ValueError:
        pass
    else:
        raise AssertionError("odd byte span not refused")


def test_group_span_must_be_whole_elements():
    # Spans that are not whole multiples of 8 cannot be spelled
    # by any element range; the arithmetic shift aliased them
    # onto honest counts (12 as 8, 4/7 as empty, -10 as -16,
    # -7 as -8, a wide spelling of 12 as 8).
    for groups in ([(0, 12)], [(0, 4)], [(0, 7)], [(100, 90)],
                   [(16, 9)], [(0, (1 << 64) + 12)], [(3, 20)]):
        try:
            decimal_index_group_count(10, groups, b"0")
        except ValueError:
            pass
        else:
            raise AssertionError("unspellable span not refused: %r"
                                 % (groups,))
    # Whole-multiple spans keep their counts, including zero,
    # negative multiples, and wide qword spellings.
    assert decimal_index_group_count(10, [(0, 8)], b"0") == (True, "1")
    assert decimal_index_group_count(10, [(0, 24)], b"0") == (True, "3")
    assert decimal_index_group_count(10, [(7, 7)], b"0") == (True, "0")
    assert decimal_index_group_count(10, [(100, 84)], b"0") == (True, "-2")
    assert decimal_index_group_count(10, [(16, 8)], b"0") == (True, "-1")
    assert decimal_index_group_count(
        10, [(1000, (1 << 64) + 1008)], b"0") == (True, "1")
    # An unspellable span in a group the index never selects is
    # never read, and parse/bound failures return before the
    # selected group's span is read at all.
    assert decimal_index_group_count(
        10, [(0, 8), (0, 5)], b"0") == (True, "1")
    assert decimal_index_group_count(10, [(0, 12)], b"x") == (False, None)
    assert decimal_index_group_count(0, [(0, 12)], b"0") == (False, None)


def test_caller_negative_index32_guarded():
    try:
        decimal_index_group_count(10, GROUPS, b"2147483648")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for negative index32")


def test_caller_missing_group_guarded():
    try:
        decimal_index_group_count(100, GROUPS, b"7")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for out-of-range index")


def test_packet_records_match_model():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    )
    starts = [w["start"] for w in records["windows"]]
    assert "0x5eeb9c0" in starts and "0x61d0df0" in starts
    assert records["census"]["0x5eeb9c0"]["direct_calls"] == []
    assert "0x5eeba04" in records["census"]["0x61d0df0"]["direct_calls"]
    assert records["rodata_format"]["address"] == "0x4464ad"
    assert records["rodata_format"]["bytes"] == "%d"


def test_packet_excerpts_present():
    caller = (PACKET_DIR / "function_0x5eeb9c0.txt").read_text()
    assert "5eeb9c0:" in caller and "5eeba04" in caller
    parser = (PACKET_DIR / "function_0x61d0df0.txt").read_text()
    assert "61d0df0:" in parser and "61d0e0c" in parser



def test_native_width_exactness():
    # Bound/begin/end are native fields: bool must not alias 1 and a
    # wide spelling of end reads as its low qword.
    assert decimal_index_group_count(3, [(1000, (1 << 64) + 1024)],
                                     b"0") == (True, "3")
    for fn in (lambda: decimal_index_group_count(True, GROUPS, b"0"),
               lambda: decimal_index_group_count(3, [(True, 1024)], b"0"),
               lambda: decimal_index_group_count(3, [(1000, True)], b"0"),
               lambda: parse_decimal_u64([52, 50])):
        try:
            fn()
        except (ValueError, TypeError):
            pass
        else:
            raise AssertionError("non-exact native field not refused")
    # Parse failure returns before the bound is read.
    assert decimal_index_group_count(True, GROUPS, b"x") == (False, None)



def test_groups_and_pair_shapes_refused():
    # A dict groups container / dict-or-bytes pair is not the
    # documented list of (begin, end) pairs.
    for groups in ({0: (1000, 1024)}, b"\x00*",
                   [{1000: 1024}], [b"\x00*"], [(1000, 1024, 0)]):
        try:
            decimal_index_group_count(10, groups, b"0")
        except ValueError:
            pass
        else:
            raise AssertionError("group shape not refused: %r" % (groups,))
    assert decimal_index_group_count(10, [(1000, 1024)], b"0") == (True, "3")


def test_text_buffer_must_be_exact_bytes_like():
    # A bytes subclass substitutes its digits through
    # __bytes__, and a memoryview over wider elements
    # reinterprets its storage as digit bytes; neither is
    # the byte view the parser reads.
    import array
    class EvilBytes(bytes):
        def __bytes__(self):
            return b"999"
    for text in (EvilBytes(b"1"),
                 memoryview(array.array("H", [0x3231])),
                 memoryview(b"1x2x")[::2],
                 memoryview(b"42").cast("B", [1, 2])):
        try:
            parse_decimal_u64(text)
        except TypeError:
            pass
        else:
            raise AssertionError("inexact text buffer accepted")
    assert parse_decimal_u64(bytearray(b"42")) == (True, 42, b"")
    assert parse_decimal_u64(memoryview(b"42")) == (True, 42, b"")



def test_pinned_constants_refused_0615():
    # OVERFLOW_THRESHOLD rebound let an index past
    # u64 parse (truncating onto group 0), and a
    # narrowed U64_MAX masked the group span at
    # another width, spelling another count.
    names = ('U64_MAX', 'OVERFLOW_THRESHOLD')
    saved = {name: getattr(_mod0615, name) for name in names}
    try:
        for field in names:
            setattr(_mod0615, field, 0)
            try:
                parse_decimal_u64(b"7")
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0615, field, saved[field])
        del _mod0615.U64_MAX
        try:
            decimal_index_group_count(10, [(0, 264)], b"0")
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted U64_MAX accepted")
    finally:
        for name, value in saved.items():
            setattr(_mod0615, name, value)
    assert parse_decimal_u64(b"18446744073709551615") == (
        True, (1 << 64) - 1, b"")
    assert parse_decimal_u64(b"18446744073709551616") == (
        False, None, b"6")
    assert decimal_index_group_count(
        10, [(0, 264), (2000, 2040)], b"1") == (True, "5")
    assert decimal_index_group_count(
        10, [(0, 264)], b"0") == (True, "33")
    assert decimal_index_group_count(
        1, [(0, 264)], b"1") == (False, None)


TESTS = [
    test_parse_plain_index,
    test_parse_leading_zeros,
    test_parse_max_u64,
    test_parse_overflow_rejects,
    test_parse_overflow_threshold_digit,
    test_parse_empty_and_nondigit_fail,
    test_parse_trailing_garbage_left_as_rest,
    test_caller_formats_indexed_group_count,
    test_caller_zero_index_and_empty_group,
    test_caller_at_or_above_bound_fails_unchanged,
    test_caller_trailing_garbage_and_parse_failure_fail,
    test_caller_odd_byte_span_refused,
    test_group_span_must_be_whole_elements,
    test_caller_negative_index32_guarded,
    test_caller_missing_group_guarded,
    test_packet_records_match_model,
    test_packet_excerpts_present,
    test_native_width_exactness,
    test_groups_and_pair_shapes_refused,
    test_text_buffer_must_be_exact_bytes_like,
    test_pinned_constants_refused_0615,
]


def main():
    for test in TESTS:
        test()
    print("%d tests passed" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
