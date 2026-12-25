"""Count/begin/inline validation in the 0x5d5aff0 node-list teardown."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from node_list_teardown_5aff0_115 import destroy


def _holder(nodes, begin, count, inline=False):
    return {"nodes": nodes, "begin": begin, "count": count,
            "inline": inline}


def _raises(holder):
    events = []
    try:
        destroy(holder, events)
    except ValueError:
        assert events == []
        return
    raise AssertionError("expected ValueError for %r" % (holder,))


def test_fractional_and_bool_counts_raise():
    assert destroy(_holder([], 1000, -1))[-1] == ("free_span", (1 << 64) - 8)
    _raises(_holder([], 1000, 1.5))
    _raises(_holder([], 1000, True))


def test_zero_begin_is_null():
    _raises(_holder([], 0, 2))
    assert destroy(_holder([], 0, 0)) == [("zero", 0), ("free_span", 0)]


def test_non_bool_inline_raises():
    _raises(_holder([], 1000, 1, inline="yes"))


def test_span_size_wraps_at_qword_width():
    assert destroy(_holder([], 1000, 1 << 61)) == [
        ("zero", 0), ("free_span", 0)]


def test_normal_holder_unchanged():
    assert destroy(_holder([object()], 1000, 3)) == [
        ("free", 16), ("zero", 24), ("free_span", 24)]


def test_null_begin_span_wrapping_to_zero_tears_down():
    # 0x5d5b033 scales the count by 8 in qword arithmetic and the
    # count is never tested: a multiple of 1 << 61 is a zero-byte
    # memset at 0x5d5b03b and a zero-size delete of null.
    for begin in (None, 0, 1 << 64):
        for count in (1 << 61, 7 << 61, (1 << 64) + (1 << 61)):
            assert destroy(_holder([object()], begin, count)) == [
                ("free", 16), ("zero", 0), ("free_span", 0)]


def test_null_begin_with_nonzero_wrapped_span_still_raises():
    for begin in (None, 0, 1 << 64):
        for count in (1, (1 << 61) + 1, (1 << 61) - 1, -1):
            _raises(_holder([object()], begin, count))
