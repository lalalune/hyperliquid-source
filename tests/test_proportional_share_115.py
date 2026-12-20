"""Tests for the node #115 proportional share at 0x5f6ad70 (RE-001).

Runs under pytest when available; also runnable directly with plain
python3 (pytest is not installed on this VM), via the __main__ runner
below. Expectations are grounded in the verbatim excerpt in
research/work-items/RE-001-proportional-share-115/.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from proportional_share_115 import (  # noqa: E402
    MASK64,
    TWO63,
    ShareObject,
    proportional_share,
)


def share(total, hi, lo, count, entries):
    return proportional_share(ShareObject(total, hi, lo, count, entries))


def test_total_zero_returns_zero():
    assert share(0, 100, 0, 1, [(0, 800)]) == 0


def test_lo_ge_hi_returns_zero():
    assert share(10, 50, 50, 1, [(0, 800)]) == 0
    assert share(10, 50, 60, 1, [(0, 800)]) == 0


def test_nonpositive_count_returns_span():
    assert share(10, 100, 30, 0, [(0, 800)]) == 70
    assert share(10, 100, 30, -3, [(0, 800)]) == 70


def test_sum_not_above_total_returns_span():
    # One entry: (800 - 0) >> 3 == 100; total 100 >= 100, so span.
    assert share(100, 100, 30, 1, [(0, 800)]) == 70
    # Two entries summing to 50, below total 100.
    assert share(100, 100, 30, 2, [(0, 160), (10, 250)]) == 70


def test_proportional_truncation():
    # Sum 200 > total 100: 70 * 200 / 100 == 140 exactly.
    assert share(100, 100, 30, 1, [(0, 1600)]) == 140
    # Sum 150 > total 100: 70 * 150 / 100 == 105 exactly.
    assert share(100, 100, 30, 1, [(0, 1200)]) == 105
    # 70 * 101 / 100 == 70.7, truncated to 70.
    assert share(100, 100, 30, 1, [(0, 808)]) == 70


def test_negative_difference_uses_arithmetic_shift():
    # diff -8 >> 3 == -1, wrapping the running sum to 2**64 - 1, which
    # as an unsigned sum exceeds any small total, so the proportional
    # path runs: span * (2**64 - 1) / total overflows the u64 result
    # conversion and lands on 0 via the indefinite path.
    assert share(7, 100, 30, 1, [(8, 0)]) == 0


def test_wrapping_sum():
    # Each entry's signed difference is -8, so each contributes -1
    # after the arithmetic shift; the wrapping sum is 2**64 - 2, above
    # total 1, so the proportional value exceeds 2**64 and converts
    # to 0 via the indefinite path.
    big = (1 << 64) - 8
    assert share(1, 100, 30, 2, [(0, big), (0, big)]) == 0


def test_double_conversion_at_2_to_63_boundary():
    # span 2**63, sum 3, total 2: value 1.5 * 2**63 == 2**63 + 2**62,
    # which takes the subtract-then-set-bit-63 arm.
    assert share(2, TWO63, 0, 1, [(0, 24)]) == TWO63 + (1 << 62)
    # span 2**63, sum 2, total 1: value 2**64, at/above 2**64, so the
    # cvttsd2si indefinite flips to 0.
    assert share(1, TWO63, 0, 1, [(0, 16)]) == 0


def test_unsigned_double_rounding():
    # span 2**53 + 1 converts to the double 2**53 (round to nearest
    # even); sum 3, total 2 gives 3 * 2**52 exactly.
    assert share(2, (1 << 53) + 1, 0, 1, [(0, 24)]) == 3 * (1 << 52)


def test_only_first_count_entries_consumed():
    # count 1 ignores the second entry entirely.
    assert share(100, 100, 30, 1, [(0, 1600), (0, 8000)]) == 140


def test_positive_count_stops_at_the_last_entry():
    def entries():
        yield (0, 16)
        raise AssertionError("unexpected read beyond count")
    assert share(1, 10, 2, 1, entries()) == 16


def test_short_entry_list_raises():
    try:
        share(100, 100, 30, 2, [(0, 1600)])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a short entry list")


def test_early_returns_leave_later_fields_unread():
    # total == 0 returns at once: hi/lo/count/entries are never
    # read, so non-integer placeholders there cannot crash it.
    # The total itself is still a qword: 2**64 reads as 0.
    assert share(0, None, None, None, None) == 0
    assert share(1 << 64, None, None, None, None) == 0
    # lo >= hi returns 0 before count/entries are read.
    assert share(10, 50, 50, None, None) == 0
    # count <= 0 returns the span before entries are read; the
    # count is a signed dword, so 2**32 reads as 0.
    assert share(10, 100, 30, 0, None) == 70
    assert share(10, 100, 30, 1 << 32, None) == 70


def test_read_fields_must_be_exact_ints():
    # Operands the routine reads must be exact integers: bool must
    # not alias a native qword/dword, and float/string/None must be
    # refused with ValueError, not crash with TypeError.
    bad = [
        (True, 100, 30, 1, [(0, 800)]),       # total
        (10.0, 100, 30, 1, [(0, 800)]),       # total
        (10, True, 30, 1, [(0, 800)]),        # hi
        (10, 100, "30", 1, [(0, 800)]),       # lo
        (10, 100, 30, True, [(0, 800)]),      # count
        (10, 100, 30, 1.0, [(0, 800)]),       # count
        (10, 100, 30, 1, [(True, 800)]),      # entry first
        (10, 100, 30, 1, [(0, 800.0)]),       # entry second
        (10, 100, 30, 1, [(0, None)]),        # entry second
    ]
    for args in bad:
        try:
            share(*args)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for %r" % (args,))
    # Wide entry qwords still wrap at native width before the
    # subtraction: second == 2**64 + 1600 reads as 1600.
    assert share(100, 100, 30, 1, [(0, (1 << 64) + 1600)]) == 140
    # Fields past count stay unread even when malformed.
    assert share(100, 100, 30, 1,
                 [(0, 1600), (True, "x")]) == 140


def test_packet_records():
    packet = os.path.join(
        os.path.dirname(__file__), "..", "research", "work-items",
        "RE-001-proportional-share-115",
    )
    with open(os.path.join(packet, "records.json")) as fh:
        records = json.load(fh)
    assert records["windows"][0]["start"] == "0x5f6ad70"
    assert records["windows"][0]["end"] == "0x5f6aece"
    assert records["artifact"]["sha256_match"] is True
    excerpt = os.path.join(packet, records["windows"][0]["excerpt"])
    with open(excerpt) as fh:
        text = fh.read()
    assert "5f6ad70:" in text and "5f6aec9:" in text


def test_exact_object_and_entry_shapes():
    # A consumed entry is an exact (first, second) tuple: bytes,
    # dict and list spellings must not be summed as a pair, a
    # non-iterable entries must refuse cleanly, and only the exact
    # ShareObject spells the modelled fields.
    for bad_entry in (b"\x00\x08", {0: 1, 8: 2}, [0, 800], (0,),
                      (0, 800, 1), "ab", None):
        try:
            share(100, 100, 30, 1, [bad_entry])
        except ValueError:
            pass
        else:
            raise AssertionError("bad entry accepted: %r" % (bad_entry,))
    for bad_entries in (5, None, 1.5):
        try:
            share(100, 100, 30, 1, bad_entries)
        except ValueError:
            pass
        else:
            raise AssertionError("bad entries accepted: %r" % (bad_entries,))

    class LyingShare(ShareObject):
        pass

    try:
        proportional_share(LyingShare(100, 100, 30, 1, [(0, 800)]))
    except ValueError:
        pass
    else:
        raise AssertionError("ShareObject subclass accepted")
    obj = ShareObject(100, 100, 30, 1, [(0, 800)])
    del obj.total
    try:
        proportional_share(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted total accepted")
    # Entries past count stay unread, whatever their shape.
    assert share(100, 100, 30, 1, [(0, 1600), b"xx"]) == 140



def test_deleted_fields_follow_native_read_points():
    # A field deleted after construction is refused only when the
    # routine actually reads it: total == 0 reads nothing else,
    # lo >= hi never reaches count/entries, and count <= 0 never
    # reaches entries. Checking all fields up front refused each
    # of these early returns.
    obj = ShareObject(0, None, None, None, None)
    del obj.hi, obj.lo, obj.count, obj.entries
    assert proportional_share(obj) == 0
    obj = ShareObject(10, 50, 50, None, None)
    del obj.count, obj.entries
    assert proportional_share(obj) == 0
    obj = ShareObject(10, 100, 30, 0, None)
    del obj.entries
    assert proportional_share(obj) == 70
    # Fields the routine does read still refuse when deleted.
    for args, field in [((10, 100, 30, 1, [(0, 800)]), "hi"),
                        ((10, 100, 30, 1, [(0, 800)]), "lo"),
                        ((10, 100, 30, 1, [(0, 800)]), "count"),
                        ((10, 100, 30, 1, [(0, 800)]), "entries")]:
        obj = ShareObject(*args)
        delattr(obj, field)
        try:
            proportional_share(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % field)
    # A str-subclass key is not the stored field: it hash-equals
    # the documented name, so attribute lookup spelled the total
    # from a field nobody stored under that name.
    class FieldName(str):
        pass

    obj = ShareObject(0, None, None, None, None)
    obj.__dict__ = {FieldName(name): value for name, value in
                    [("total", 0), ("hi", None), ("lo", None),
                     ("count", None), ("entries", None)]}
    try:
        proportional_share(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("str-subclass total key accepted")


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print("ALL %d TESTS PASSED" % len(tests))
