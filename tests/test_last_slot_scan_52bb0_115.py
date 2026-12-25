"""Tests for the node #115 last-slot scan model (0x5d52bb0)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from last_slot_scan_52bb0_115 import last_slot_scan


def _never(_idx):
    raise AssertionError("fallback must not be called")


def _never_count(_count):
    raise AssertionError("fallback must not be called")


def test_count_one_returns_one_without_table():
    result, events = last_slot_scan(1, [], _never, _never_count)
    assert result == 1
    assert events == [("entry_call", 0x60D5390)]


def test_count_is_read_as_signed_32_bit_ecx():
    for count, expected in [(0x80000001, -2147483647), (0xFFFFFFFF, -1), (2**32, 0), (2**32 + 1, 1)]:
        result, events = last_slot_scan(count, [], _never, _never_count)
        assert result == expected
        assert events == [("entry_call", 0x60D5390)]


def test_count_minimum_wraps_to_highest_index_before_the_guard():
    # 0x5d52bc2 decrements the dword before 0x5d52be0 tests its sign.
    top = 0x7FFFFFFF
    entries = {top: (0, 0), top - 1: (0, 8)}
    result, events = last_slot_scan(0x80000000, entries, lambda idx: 9, lambda count: 9)
    assert result == top
    assert events == [("entry_call", 0x60D5390), ("first", top, 9), ("second", -2147483648, 9)]


def test_winning_highest_index_wraps_signed_return():
    top = 0x7FFFFFFF
    # 0x5d52c31 adds one into r13d. Both winning paths return that dword.
    result, _ = last_slot_scan(0x80000000, {top: (0, 8)}, _never, _never_count)
    assert result == -2147483648
    result, events = last_slot_scan(0x80000000, {top: (0, 0)}, lambda idx: 1, lambda count: 2)
    assert result == -2147483648
    assert events == [("entry_call", 0x60D5390), ("first", top, 1), ("second", -2147483648, 2)]


def test_shifted_span_uses_the_signed_low_dword():
    # The 64-bit quotient can be positive while its low dword is negative
    # or zero. With both fallbacks tied the only entry then loses.
    for wide in (0x80000000, 0x100000000):
        result, events = last_slot_scan(2, {1: (0, wide * 8)}, lambda idx: 3, lambda count: 3)
        assert result == 1
        assert events == [("entry_call", 0x60D5390), ("first", 1, 3), ("second", 2, 3)]

    # A negative 64-bit quotient can also have positive low dword 1.
    result, events = last_slot_scan(2, {1: ((2**32 - 1) * 8, 0)}, _never, _never_count)
    assert (result, events) == (2, [("entry_call", 0x60D5390)])


def test_count_zero_returns_zero_without_table():
    result, _events = last_slot_scan(0, [], _never, _never_count)
    assert result == 0


def test_top_entry_positive_span_returns_count():
    entries = [(0, 0), (0, 0), (10, 10 + 8)]
    result, _events = last_slot_scan(3, entries, _never, _never_count)
    assert result == 3


def test_lower_entry_positive_span_after_empty_top():
    # Top index 2 has span 0 and a losing fallback pair; index 1 wins
    # on span, so the fallback pair is consulted exactly once.
    calls = []

    def first(idx):
        calls.append(("first", idx))
        return 7

    def second(count):
        calls.append(("second", count))
        return 7

    entries = [(0, 0), (5, 5 + 16), (9, 9)]
    result, _events = last_slot_scan(3, entries, first, second)
    assert result == 2
    assert calls == [("first", 2), ("second", 3)]


def test_fallback_ordering_wins():
    def first(idx):
        return 3

    def second(count):
        return 4

    entries = [(0, 0), (0, 0), (0, 0)]
    result, _events = last_slot_scan(3, entries, first, second)
    assert result == 3


def test_fallback_receives_index_and_original_count():
    seen = []

    def first(idx):
        seen.append(("first", idx))
        return 9

    def second(count):
        seen.append(("second", count))
        return 9

    entries = [(0, 0), (0, 0), (0, 0), (0, 0)]
    result, _events = last_slot_scan(4, entries, first, second)
    assert result == 1
    assert seen == [("first", 3), ("second", 4),
                    ("first", 2), ("second", 4),
                    ("first", 1), ("second", 4)]


def test_exhaustion_returns_one_and_never_reads_index_zero():
    def first(idx):
        return 5

    def second(count):
        return 5

    # Index 0 entry is a sentinel that would win on span if read.
    entries = [(0, 10 ** 6), (0, 0), (0, 0)]
    result, _events = last_slot_scan(3, entries, first, second)
    assert result == 1


def test_negative_span_does_not_win():
    def first(idx):
        return 1

    def second(count):
        return 2

    # high < low gives a negative span; the fallback pair wins instead.
    entries = [(0, 0), (100, 84)]
    result, _events = last_slot_scan(2, entries, first, second)
    assert result == 2


def test_zero_span_does_not_win():
    def first(idx):
        return 8

    def second(count):
        return 8

    entries = [(0, 0), (42, 42)]
    result, _events = last_slot_scan(2, entries, first, second)
    assert result == 1


def test_non_integer_count_entry_and_fallback_rejected():
    import pytest

    for bad in (True, 1.5, "2"):
        with pytest.raises(ValueError):
            last_slot_scan(bad, [], _never, _never_count)
    for entry in ((True, 8), (0, 8.0), (0, "8")):
        with pytest.raises(ValueError):
            last_slot_scan(2, {1: entry}, _never, _never_count)
    calls = []

    def first(_idx):
        calls.append("first")
        return True

    def second(_count):
        calls.append("second")
        return 2

    with pytest.raises(ValueError):
        last_slot_scan(2, {1: (0, 0)}, first, second)
    # Both fallback calls happen before either result is read.
    assert calls == ["first", "second"]
    with pytest.raises(ValueError):
        last_slot_scan(2, {1: (0, 0)}, lambda idx: 1, lambda count: "2")


def test_unread_entry_stays_unread_and_native_width_preserved():
    # Index 0 is never read, so a malformed sentinel there is ignored.
    entries = [(0, "bad"), (5, 21), (9, 9)]
    result, _events = last_slot_scan(3, entries, lambda idx: 7, lambda count: 7)
    assert result == 2
    # Genuine integers still wrap at native width: entry high 2**64+8
    # reads as qword 8 (winning span), fallback 2**64+1 reads as 1.
    result, _events = last_slot_scan(2, {1: (0, 2**64 + 8)}, _never, _never_count)
    assert result == 2
    result, events = last_slot_scan(2, {1: (0, 0)}, lambda idx: 2**64 + 1,
                                     lambda count: 2)
    assert result == 2
    assert events[-2:] == [("first", 1, 1), ("second", 2, 2)]


def test_entry_must_be_exact_pair_tuple():
    import pytest

    # A bytes/bytearray entry would unpack as byte values (0, 16 ->
    # winning span), a dict as its keys, a list as the pair itself.
    for entry in (b"\x00\x10", bytearray(b"\x00\x10"), {0: 1, 16: 2},
                  [0, 16], (0, 16, 32), (16,)):
        with pytest.raises(ValueError):
            last_slot_scan(2, {1: entry}, _never, _never_count)

    class Pair(tuple):
        pass

    with pytest.raises(ValueError):
        last_slot_scan(2, {1: Pair((0, 16))}, _never, _never_count)


def test_entries_and_fallbacks_are_exact_shapes():
    import pytest

    class Table(list):
        pass

    class Sparse(dict):
        pass

    for entries in (Table([(0, 0), (0, 16)]), Sparse({1: (0, 16)}),
                    "ab", b"ab", None):
        with pytest.raises(ValueError):
            last_slot_scan(2, entries, _never, _never_count)
    # Exact list/tuple/dict tables still scan as before.
    for entries in ([(0, 0), (0, 16)], ((0, 0), (0, 16)), {1: (0, 16)}):
        result, _events = last_slot_scan(2, entries, _never, _never_count)
        assert result == 2

    # A non-callable second fallback is refused before the first
    # fallback is called, so its side effects are not stranded.
    calls = []

    def first(idx):
        calls.append(idx)
        return 1

    with pytest.raises(ValueError):
        last_slot_scan(2, {1: (0, 0)}, first, None)
    assert calls == []
    with pytest.raises(ValueError):
        last_slot_scan(2, {1: (0, 0)}, None, _never_count)


def test_sparse_table_keys_are_exact_integer_indices():
    import pytest

    # A sparse table keyed by True/1.0 hash-equals index 1
    # without being it, and a missing index crashes with a raw
    # KeyError/IndexError: the read index must be an exact
    # integer key, or in range for a list/tuple table.
    for entries in ({True: (0, 16)}, {1.0: (0, 16)}, {2: (0, 16)},
                    [(0, 0)]):
        with pytest.raises(ValueError):
            last_slot_scan(2, entries, _never, _never_count)
    # Exact integer keys and in-range tables still scan, and
    # keys at indices the scan never reads stay unread.
    result, _events = last_slot_scan(2, {1: (0, 16)}, _never, _never_count)
    assert result == 2
    result, _events = last_slot_scan(2, {0.0: "bad", 1: (0, 16)},
                                     _never, _never_count)
    assert result == 2
    # The wrapped count reads the highest index: a list table
    # too short for it refuses instead of crashing.
    with pytest.raises(ValueError):
        last_slot_scan(0x80000000, [(0, 0), (0, 8)], _never, _never_count)


def test_non_multiple_entry_spans_are_refused():
    import pytest

    # (low, high) bounds a range of 8-byte elements: a span that
    # is not a multiple of 8 is no whole-element range, yet the
    # shift floored it onto an honest count (12 won as 8, 4 fell
    # through as the empty range, -10 aliased -16).
    for entry in ((0, 12), (0, 4), (0, 20), (100, 90), (16, 9),
                  (0, 2**64 + 12)):
        with pytest.raises(ValueError):
            last_slot_scan(2, {1: entry}, _never, _never_count)
    # Whole multiples keep their arms: 8 wins on span, 0 and -16
    # fall through to the fallback pair, and an unread index-0
    # entry with a non-multiple span stays unread.
    result, _events = last_slot_scan(2, {1: (0, 8)}, _never, _never_count)
    assert result == 2
    result, _events = last_slot_scan(
        2, [(0, 5), (0, 8)], _never, _never_count)
    assert result == 2
    result, events = last_slot_scan(
        2, {1: (100, 84)}, lambda idx: 1, lambda count: 2)
    assert result == 2
    assert events[-2:] == [("first", 1, 1), ("second", 2, 2)]

def test_tampered_pinned_constants_refused_2015():
    # MASK32=0 returned count 0 for a count of 2; ENTRY_CALL=0
    # logged a callee the binary never calls; a deleted MASK64
    # crashed the span read raw.
    import last_slot_scan_52bb0_115 as subject
    saved = (subject.MASK32, subject.MASK64, subject.ENTRY_CALL)
    try:
        subject.MASK32 = 0
        try:
            last_slot_scan(2, [], _never, _never_count)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered MASK32 accepted")
        subject.MASK32 = saved[0]
        subject.ENTRY_CALL = 0
        try:
            last_slot_scan(1, [], _never, _never_count)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered ENTRY_CALL accepted")
        subject.ENTRY_CALL = saved[2]
        del subject.MASK64
        try:
            last_slot_scan(2, {1: (0, 8)}, _never, _never_count)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted MASK64 accepted")
    finally:
        subject.MASK32, subject.MASK64, subject.ENTRY_CALL = saved
    assert last_slot_scan(1, [], _never, _never_count) == \
        (1, [("entry_call", 0x60D5390)])
