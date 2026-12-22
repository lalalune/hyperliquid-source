#!/usr/bin/env python3
"""Tests for the node #115 record-loop teardown model 0x5d59510."""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from record_loop_teardown_59510_115 import (  # noqa: E402
    FIELDS, record_loop_teardown)

SHORT = ("short",)


def _record(capacities):
    return [("heap", cap) if cap is not None else SHORT
            for cap in capacities]


def test_empty_range_null_buffer():
    assert record_loop_teardown({"records": [], "buffer_size": None}) == []


def test_empty_range_heap_buffer():
    assert record_loop_teardown(
        {"records": [], "buffer_size": 0x100}) == [("free_buffer", 0x100)]


def test_single_record_all_short():
    ops = record_loop_teardown(
        {"records": [[SHORT] * 11], "buffer_size": 0x1D8})
    assert len(ops) == 12
    assert all(op[2] == "skip_string" for op in ops[:11])
    assert ops[-1] == ("free_buffer", 0x1D8)


def test_single_record_all_heap_in_field_order():
    caps = [0x10 * i for i in range(11)]
    ops = record_loop_teardown(
        {"records": [_record(caps)], "buffer_size": 0x1D8})
    assert [op[3] for op in ops[:11]] == [cap + 1 for cap in caps]
    assert [op[1] for op in ops[:11]] == list(range(11))


def test_field_offsets_match_binary_order():
    assert FIELDS[0] == (0x1B0, 0x1C0)
    assert FIELDS[-1] == (0x000, 0x010)
    assert len(FIELDS) == 11


def test_two_records_second_starts_after_first_last_field():
    first = _record([None] * 11)
    second = _record([0x20] + [None] * 10)
    ops = record_loop_teardown(
        {"records": [first, second], "buffer_size": 0x3B0})
    assert ops[11] == (1, 0, "free_string", 0x21)
    assert ops[-1] == ("free_buffer", 0x3B0)
    assert len(ops) == 23


def test_mixed_short_and_heap():
    record = [("heap", 0x07)] + [SHORT] * 9 + [("heap", 0x03)]
    ops = record_loop_teardown({"records": [record], "buffer_size": 0x1D8})
    assert ops[0] == (0, 0, "free_string", 0x08)
    assert ops[10] == (0, 10, "free_string", 0x04)
    assert ops[-1] == ("free_buffer", 0x1D8)


def test_buffer_free_size_passes_through():
    ops = record_loop_teardown({"records": [], "buffer_size": 0x5A0})
    assert ops == [("free_buffer", 0x5A0)]


def _expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_capacities_and_buffer_read_at_native_qword_width():
    record = [("heap", (1 << 64) + 7), ("heap", -1)] + [SHORT] * 9
    ops = record_loop_teardown(
        {"records": [record], "buffer_size": (1 << 64) + 0x1D8})
    assert (0, 0, "free_string", 8) in ops, ops
    assert (0, 1, "free_string", 0) in ops, ops
    assert ops[-1] == ("free_buffer", 0x1D8), ops
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [[("heap", True)] + [SHORT] * 10], "buffer_size": 0}))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [], "buffer_size": True}))


def test_wrong_field_count_is_rejected():
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [[SHORT] * 10], "buffer_size": 0x1D8}))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [[SHORT] * 12], "buffer_size": 0x1D8}))


def test_unknown_field_kind_is_rejected():
    record = [("shrot", 3)] + [SHORT] * 10
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [record], "buffer_size": 0x1D8}))


def test_invalid_capacity_and_buffer_are_rejected():
    for bad in (True, 1.5, "7"):
        record = [("heap", bad)] + [SHORT] * 10
        _expect_value_error(lambda record=record: record_loop_teardown(
            {"records": [record], "buffer_size": 0x1D8}))
        _expect_value_error(lambda bad=bad: record_loop_teardown(
            {"records": [], "buffer_size": bad}))


def test_null_buffer_with_records_is_rejected():
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [[SHORT] * 11], "buffer_size": None}))


def test_capacity_plus_one_wraps_at_qword_width():
    record = [("heap", (1 << 64) - 1)] + [SHORT] * 10
    ops = record_loop_teardown({"records": [record], "buffer_size": 0x1D8})
    assert ops[0] == (0, 0, "free_string", 0)

def test_exact_shapes_refused():
    class D(dict):
        pass

    class S(str):
        pass

    _expect_value_error(lambda: record_loop_teardown(
        D(records=[], buffer_size=0x1D8)))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": (), "buffer_size": 0x1D8}))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [tuple([SHORT] * 11)], "buffer_size": 0x1D8}))
    for field in (["heap", 3], ("short", 3), ("heap", 3, 4),
                  (S("heap"), 3)):
        record = [field] + [SHORT] * 10
        _expect_value_error(lambda record=record: record_loop_teardown(
            {"records": [record], "buffer_size": 0x1D8}))


def test_exact_holder_key_set():
    # A missing field refuses with ValueError, not a raw KeyError,
    # and extra or non-string keys beside the shape refuse too.
    for bad in ({}, {"records": []}, {"buffer_size": None},
                {"records": [], "buffer_size": None, "extra": 1},
                {"records": [], "buffer_size": None, 1: 0}):
        _expect_value_error(
            lambda bad=bad: record_loop_teardown(bad))
    assert record_loop_teardown(
        {"records": [], "buffer_size": None}) == []


def test_refusals_do_not_render_untrusted_values():
    # A malformed value whose __repr__ raises must not mask the
    # documented ValueError refusal with that exception.
    class Boom:
        def __repr__(self):
            raise RuntimeError("repr boom")

    _expect_value_error(lambda: record_loop_teardown(
        {"records": [[("short", Boom())] + [SHORT] * 10],
         "buffer_size": 0}))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": Boom(), "buffer_size": 0}))
    _expect_value_error(lambda: record_loop_teardown(Boom()))
    _expect_value_error(lambda: record_loop_teardown(
        {"records": [Boom()], "buffer_size": 0}))
    assert record_loop_teardown(
        {"records": [], "buffer_size": None}) == []
