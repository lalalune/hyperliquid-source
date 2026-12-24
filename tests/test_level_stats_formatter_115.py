"""Tests for the node #115 level-stats formatter (tools/level_stats_formatter_115.py).

Run with pytest, or directly: python3 tests/test_level_stats_formatter_115.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from level_stats_formatter_115 import (
    HEADER,
    format_levels,
    group_sum,
    leaf_sum,
    level_line,
)

HEADER_TEXT = "Level Files Size(MB)\n--------------------\n"


def group(sizes):
    """A level group: one element dict per pointer, None for a null pointer."""
    return {"elements": [
        None if size is None else {"size_field": size} for size in sizes
    ]}


def test_header_constant():
    assert HEADER == HEADER_TEXT


def test_zero_and_negative_count_yield_header_only():
    assert format_levels(0, []) == HEADER_TEXT
    assert format_levels(-3, []) == HEADER_TEXT


def test_single_level_line():
    # A null pointer ends the leaf walk: only the leading 1048576-byte
    # element counts toward the sum (1 MiB), while the printed count is
    # still the full pointer count (3).
    line = level_line(0, group([1048576, None, 1048576]))
    assert line == "%3d %8d %8.0f\n" % (0, 3, 1)


def test_leading_run_stops_at_first_null():
    # Two leading elements sum to 2 MiB; the trailing element after the
    # null is never reached.
    assert leaf_sum(group([1048576, 1048576, None, 1048576])) == 2 * 1048576
    assert level_line(0, group([1048576, 1048576, None, 1048576])) == (
        "%3d %8d %8.0f\n" % (0, 4, 2)
    )


def test_empty_group_line():
    assert level_line(1, group([])) == "%3d %8d %8.0f\n" % (1, 0, 0)


def test_null_only_group_sums_to_zero():
    assert leaf_sum(group([None, None])) == 0
    assert group_sum(group([None])) == 0


def test_multiple_levels_end_to_end():
    out = format_levels(3, [
        group([1048576]),
        group([]),
        group([524288, 524288]),
    ])
    assert out == HEADER_TEXT + (
        "%3d %8d %8.0f\n" % (0, 1, 1)
        + "%3d %8d %8.0f\n" % (1, 0, 0)
        + "%3d %8d %8.0f\n" % (2, 2, 1)
    )


def test_fractional_megabytes_round_to_nearest():
    # 1572864 bytes = 1.5 MiB -> %8.0f prints 2 (round-half-to-even).
    assert level_line(0, group([1572864])) == "%3d %8d %8.0f\n" % (0, 1, 2)
    # 262144 bytes = 0.25 MiB -> prints 0.
    assert level_line(0, group([262144])) == "%3d %8d %8.0f\n" % (0, 1, 0)


def test_wrapped_sum_read_as_unsigned_megabytes():
    # Two +0x10 fields summing past 2**63 wrap to a negative int64;
    # the formatter converts that wrapped value as unsigned, so the
    # size is huge, not negative.
    big = (1 << 63) + 1048576
    line = level_line(0, group([big, big]))
    total = ((big + big) & ((1 << 64) - 1))
    expected_mb = float(total) * (2.0 ** -20)
    assert line == "%3d %8d %8.0f\n" % (0, 2, expected_mb)
    assert float(line.split()[2]) > 0


def test_wide_level_index():
    assert level_line(100, group([1048576])).startswith("100 ")


def test_count_and_index_read_at_signed_32_bit_width():
    # The bound at [outer + 0x778] is loaded into %edi and tested
    # signed (5eecc50/5eecc57), and the loop index in %ebx is what
    # %3d prints: both are signed 32-bit reads, so values past
    # 2**32 wrap instead of widening the loop or the printed index.
    one = group([1048576])
    assert format_levels(2**32 + 1, [one, one]) == HEADER_TEXT + (
        "%3d %8d %8.0f\n" % (0, 1, 1)
    )
    assert format_levels(0x80000000, [one]) == HEADER_TEXT
    assert level_line(2**32 + 1, one) == "%3d %8d %8.0f\n" % (1, 1, 1)
    assert level_line(0x80000000, one).startswith("-2147483648 ")


def test_missing_group_raises():
    try:
        format_levels(2, [group([1])])
    except IndexError:
        pass
    else:
        raise AssertionError("expected IndexError for a missing level group")


def test_container_shapes():
    # A dict `groups` is read by integer key and a dict
    # `elements` walked by its keys; neither is the documented
    # level array / element range. The non-positive count arm
    # reads no group, so its groups shape stays unread, and a
    # tuple array still formats.
    one = group([1048576])
    for fn in (lambda: format_levels(1, {0: one}),
               lambda: leaf_sum({"elements": {0: {"size_field": 1}}}),
               lambda: level_line(0, {"elements": b"\x01"}),
               lambda: leaf_sum({"elements": [("size_field", 1)]})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("container shape not refused")
    assert format_levels(0, {0: one}) == HEADER_TEXT
    assert format_levels(1, (one,)) == HEADER_TEXT + (
        "%3d %8d %8.0f\n" % (0, 1, 1))


def test_missing_field_guards():
    try:
        leaf_sum({})
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing elements field")


def test_str_subclass_field_keys_refused():
    # A str-subclass key hash-equals "elements"/"size_field"
    # without being the documented field name: the plain lookup
    # accepted it and summed a record nobody modelled. It is the
    # missing field, refused with the same KeyError as an absent
    # field. Elements past the null stop stay unread.
    class S(str):
        pass

    for fn in (lambda: leaf_sum({S("elements"): [{"size_field": 1}]}),
               lambda: leaf_sum({"elements": [{S("size_field"): 1}]}),
               lambda: level_line(0, {S("elements"): []})):
        try:
            fn()
        except KeyError:
            pass
        else:
            raise AssertionError("str-subclass field key not refused")
    assert leaf_sum(group([1048576])) == 1048576
    assert leaf_sum({"elements": [
        {"size_field": 1048576}, None, {S("size_field"): 1}]}) == 1048576


def test_packet_checks():
    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-level-stats-formatter-115"
    assert (packet / "records.json").exists()
    assert (packet / "MANIFEST.sha256").exists()
    for name in ("getter_0x5eecbb0.objdump", "group_sum_0x5f6c300.objdump",
                 "leaf_0x5da4de0.objdump"):
        assert (packet / name).exists()


def test_native_width_exactness_2300():
    # Count/index are signed dwords and size_field a qword: bool and
    # float spellings refuse instead of aliasing 1 / truncating.
    for bad in (True, 1.0, "1"):
        for fn in (lambda b=bad: format_levels(b, [group([1])]),
                   lambda b=bad: level_line(b, group([1])),
                   lambda b=bad: leaf_sum(group([b]))):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {bad!r}")
    # Elements after the null stop and groups past the count are
    # never read, however malformed.
    assert leaf_sum(group([1048576, None, "unread"])) == 1048576
    assert format_levels(1, [group([1048576]), "unread"]) == (
        HEADER_TEXT + "%3d %8d %8.0f\n" % (0, 1, 1))
    assert format_levels(0, ["unread"]) == HEADER_TEXT
    # A wide size_field wraps at qword width.
    assert leaf_sum(group([(1 << 64) + 5])) == 5


def test_leaf_sum_is_unsigned():
    # 0x5da4e04 adds qwords and 0x5da4e16 returns them; 0x5eecd09
    # (test/jns) then converts a sum with bit 63 set as unsigned.
    assert leaf_sum(group([1 << 63])) == 1 << 63
    assert group_sum(group([(1 << 64) - 1])) == (1 << 64) - 1
    assert leaf_sum(group([1 << 63, 1 << 62])) == 3 << 62
    assert leaf_sum(group([1 << 63, 1 << 63, 7])) == 7
    assert level_line(0, group([1 << 63])) == "%3d %8d %8.0f\n" % (0, 1, 1 << 43)


def test_append_into_out_and_max_string_size_guard():
    # 0x5eecbb6 / 0x5eecc35..0x5eecc4b / 0x5eeccc4..0x5eecce1 / 0x5eecd5a..0x5eecd74:
    # appends header and lines into caller's *out, throwing length_error when
    # 0x3fffffffffffffff - out.size() < chunk_len.
    from level_stats_formatter_115 import MAX_STRING_SIZE
    assert MAX_STRING_SIZE == 0x3FFFFFFFFFFFFFFF
    assert format_levels(0, [], out="prefix:") == "prefix:" + HEADER_TEXT
    one = group([1048576])
    line0 = "%3d %8d %8.0f\n" % (0, 1, 1)
    assert format_levels(1, [one], out="prefix:") == "prefix:" + HEADER_TEXT + line0
    # Header append overflow (0x5eecc35..0x5eecc3f -> 0x5eecd5a)
    try:
        format_levels(0, [], out_len=MAX_STRING_SIZE - len(HEADER_TEXT) + 1)
    except OverflowError:
        pass
    else:
        raise AssertionError("header append past MAX_STRING_SIZE did not raise OverflowError")
    # Exact fit on header succeeds
    assert format_levels(0, [], out_len=MAX_STRING_SIZE - len(HEADER_TEXT)) == HEADER_TEXT
    # Line append overflow after header succeeds (0x5eeccc4..0x5eeccce -> 0x5eecd5a)
    try:
        format_levels(1, [one], out_len=MAX_STRING_SIZE - len(HEADER_TEXT) - len(line0) + 1)
    except OverflowError:
        pass
    else:
        raise AssertionError("line append past MAX_STRING_SIZE did not raise OverflowError")
    # Non-exact out / out_len rejected
    for bad_out in (123, b"x"):
        try:
            format_levels(0, [], out=bad_out)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted bad out {bad_out!r}")
    for bad_len in (True, -1, MAX_STRING_SIZE + 1, "0"):
        try:
            format_levels(0, [], out_len=bad_len)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted bad out_len {bad_len!r}")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
    print(f"{len(tests)} tests passed")
