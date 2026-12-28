#!/usr/bin/env python3
"""Tests for tools/record_teardown_593f0_115.py.

Run directly (pytest is not installed on this VM):
    python3 -c "import tests.test_record_teardown_593f0_115 as t; ..."
or via the packet checker research/work-items/RE-001-record-teardown-593f0-115/verify.py,
which invokes every test_ function here.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from record_teardown_593f0_115 import record_teardown


def _holder(elements, buffer):
    return {"elements": elements, "buffer": buffer}


SHORT = ("short",)


def _heap(cap):
    return ("heap", cap)


def test_empty_null_buffer():
    ops = record_teardown(_holder([], None))
    assert ops == ["return_null_buffer"], ops


def test_empty_nonnull_buffer():
    ops = record_teardown(_holder([], 0x130))
    assert ops == [("free_buffer", 0x130)], ops


def test_all_short_fields():
    ops = record_teardown(_holder([[SHORT] * 4], 0x130))
    assert ops == [(0, 0, "skip_short_field"), (0, 1, "skip_short_field"),
                   (0, 2, "skip_short_field"), (0, 3, "skip_short_field"),
                   ("free_buffer", 0x130)], ops


def test_field_order_and_sizes():
    # Field order in the binary is +0x100, +0xe0, +0x50, +0x30,
    # each freed as (pointer, capacity + 1).
    ops = record_teardown(_holder(
        [[_heap(0x0F), _heap(0x1F), _heap(0x2F), _heap(0x3F)]], 0x130))
    assert ops == [(0, 0, "free_field", 0x10), (0, 1, "free_field", 0x20),
                   (0, 2, "free_field", 0x30), (0, 3, "free_field", 0x40),
                   ("free_buffer", 0x130)], ops


def test_zero_capacity_heap_field():
    ops = record_teardown(_holder([[SHORT, SHORT, SHORT, _heap(0)]], 0x130))
    assert (0, 3, "free_field", 1) in ops, ops


def test_two_records_order():
    ops = record_teardown(_holder(
        [[SHORT, _heap(0x07), SHORT, SHORT],
         [_heap(0x00), SHORT, SHORT, _heap(0x03)]], 0x260))
    assert ops == [(0, 0, "skip_short_field"), (0, 1, "free_field", 0x08),
                   (0, 2, "skip_short_field"), (0, 3, "skip_short_field"),
                   (1, 0, "free_field", 1), (1, 1, "skip_short_field"),
                   (1, 2, "skip_short_field"), (1, 3, "free_field", 0x04),
                   ("free_buffer", 0x260)], ops


def test_null_buffer_with_records_raises():
    try:
        record_teardown(_holder([[SHORT] * 4], None))
    except ValueError:
        return
    raise AssertionError("expected ValueError for null buffer with records")


def test_wrong_field_count_raises():
    try:
        record_teardown(_holder([[SHORT] * 3], 0x130))
    except ValueError:
        return
    raise AssertionError("expected ValueError for a 3-field record")


def _expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_capacities_and_buffer_read_at_native_qword_width():
    ops = record_teardown(_holder(
        [[("heap", (1 << 64) + 7), ("heap", -1), SHORT, SHORT]],
        (1 << 64) + 0x130))
    assert (0, 0, "free_field", 8) in ops, ops
    assert (0, 1, "free_field", 0) in ops, ops
    assert ops[-1] == ("free_buffer", 0x130), ops
    _expect_value_error(lambda: record_teardown(_holder([], True)))
    _expect_value_error(lambda: record_teardown(
        _holder([[("heap", True), SHORT, SHORT, SHORT]], 0)))


def test_bool_heap_capacity_is_rejected():
    _expect_value_error(lambda: record_teardown(
        _holder([[SHORT, SHORT, SHORT, _heap(True)]], 0x130)))


def test_unknown_field_kind_is_rejected():
    _expect_value_error(lambda: record_teardown(
        _holder([[SHORT, SHORT, SHORT, ("shrot", 3)]], 0x130)))


def test_each_field_uses_low_qword_of_capacity_plus_one():
    ops = record_teardown(_holder([[_heap((1 << 64) - 1)] * 4], 0x130))
    assert ops == [(0, i, "free_field", 0) for i in range(4)] + [("free_buffer", 0x130)]


def test_begin_reloaded_only_after_traversal():
    # The buffer exit follows the stored buffer after the record
    # walk: empty range frees the buffer as stored, a walked
    # range frees it after every field op. The holder is the
    # plain dict: a dict subclass answering a different buffer
    # on the reload is refused (see test_exact_shapes_refused).
    assert record_teardown(_holder([], 0)) == [("free_buffer", 0)]
    for last in (SHORT, _heap(3)):
        ops = record_teardown(_holder([[SHORT] * 3 + [last]], 0x260))
        assert len(ops) == 5 and ops[-1] == ("free_buffer", 0x260)

def test_exact_shapes_refused():
    class S(str):
        pass

    class Lying(dict):
        pass

    _expect_value_error(lambda: record_teardown(
        Lying(elements=[], buffer=0x130)))
    for bad in (["elements"], "holder", True, {},
                {"elements": []}, {"buffer": 0x130}):
        _expect_value_error(lambda bad=bad: record_teardown(bad))
    _expect_value_error(lambda: record_teardown(_holder((), 0x130)))
    _expect_value_error(lambda: record_teardown(
        _holder([tuple([SHORT] * 4)], 0x130)))
    for field in (["heap", 3], ("short", 3), ("heap", 3, 4),
                  (S("heap"), 3)):
        _expect_value_error(lambda field=field: record_teardown(
            _holder([[field, SHORT, SHORT, SHORT]], 0x130)))


def test_buffer_smaller_than_record_range_refused():
    # One 0x130-byte record needs a 0x130-byte buffer span; two
    # need 0x260. A capacity end inside the range used to dispose
    # every field and free the truncated buffer.
    for elements, buffer in [
            ([[_heap(5)] * 4], 0),
            ([[_heap(5)] * 4], 0x12F),
            ([[SHORT] * 4, [SHORT] * 4], 0x130),
            ([[SHORT] * 4, [SHORT] * 4], 0x25F)]:
        _expect_value_error(
            lambda e=elements, b=buffer: record_teardown(_holder(e, b)))
    # Exact spans (and an empty range with a zero span) stay valid.
    assert record_teardown(_holder([[SHORT] * 4], 0x130))[-1] == (
        "free_buffer", 0x130)
    assert record_teardown(_holder([], 0)) == [("free_buffer", 0)]
