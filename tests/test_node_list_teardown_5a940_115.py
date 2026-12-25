#!/usr/bin/env python3
"""Tests for the node #115 node-list teardown model."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from node_list_teardown_5a940_115 import (  # noqa: E402
    destroy_holder, destroy_node)


def test_null_head_heap_buffer_only_clears_and_frees():
    assert destroy_holder([], "heap", 3) == [
        ("memset_buffer", 24), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 24)]


def test_null_head_inline_buffer_is_not_freed():
    assert destroy_holder([], "inline", 2) == [
        ("memset_buffer", 16), ("zero_fields", ["+0x10", "+0x18"])]


def test_null_begin_zero_count_clears_nothing_and_frees_zero():
    # The code path still runs the buffer phase; the free size is 0.
    assert destroy_holder([], None, 0) == [
        ("memset_buffer", 0), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 0)]


def test_one_node_frees_exactly_0x38():
    assert destroy_node() == [("free_node", 0x38)]


def test_three_nodes_run_in_list_order_then_buffer_phase():
    assert destroy_holder([None, None, None], "heap", 1) == [
        ("free_node", 0x38), ("free_node", 0x38),
        ("free_node", 0x38), ("memset_buffer", 8),
        ("zero_fields", ["+0x10", "+0x18"]), ("free_buffer", 8)]


def test_nodes_free_before_buffer_phase():
    ops = destroy_holder([None], "inline", 0)
    assert ops[0] == ("free_node", 0x38)
    assert ops[1] == ("memset_buffer", 0)


def test_holder_itself_never_freed():
    ops = destroy_holder([None], "heap", 1)
    assert all(op[0] != "free_holder" for op in ops)


def test_null_begin_nonzero_count_is_not_modelled():
    try:
        destroy_holder([], None, 1)
    except ValueError:
        return
    raise AssertionError("null begin with nonzero count was modelled")


def _expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_unknown_begin_kind_is_rejected():
    _expect_value_error(lambda: destroy_holder([], "inlnie", 1))


def test_count_read_at_native_qword_width():
    assert destroy_holder([], None, 1 << 64) == [
        ("memset_buffer", 0), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 0)]
    assert destroy_holder([], "heap", -1) == [
        ("memset_buffer", 0xFFFFFFFFFFFFFFF8),
        ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 0xFFFFFFFFFFFFFFF8)]
    _expect_value_error(lambda: destroy_holder([], "heap", True))
    _expect_value_error(lambda: destroy_holder([], None, (1 << 64) + 1))


def test_fractional_count_is_rejected():
    _expect_value_error(lambda: destroy_holder([], "heap", 0.5))


def test_exact_shapes_refused():
    class S(str):
        pass

    _expect_value_error(lambda: destroy_holder("abc", "heap", 0))
    _expect_value_error(lambda: destroy_holder({"a": 1}, "heap", 0))
    _expect_value_error(lambda: destroy_holder((None,), "heap", 0))
    _expect_value_error(lambda: destroy_holder([], S("heap"), 0))


def test_tampered_size_constants_refused_1945():
    # NODE_SIZE=0 freed each node with size 0; MASK64=0 read
    # the buffer count as 0 and collapsed memset/free sizes.
    import node_list_teardown_5a940_115 as subject
    saved = (subject.NODE_SIZE, subject.MASK64)
    try:
        subject.NODE_SIZE = 0
        _expect_value_error(lambda: destroy_node())
        _expect_value_error(lambda: destroy_holder([object()], "heap", 3))
        subject.NODE_SIZE = saved[0]
        subject.MASK64 = 0
        _expect_value_error(lambda: destroy_holder([], "heap", 3))
        del subject.MASK64
        _expect_value_error(lambda: destroy_holder([], "heap", 3))
    finally:
        subject.NODE_SIZE, subject.MASK64 = saved
    assert destroy_node() == [("free_node", 0x38)]
    assert destroy_holder([], "heap", 3) == [
        ("memset_buffer", 24), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 24)]


def test_zero_qword_begin_treated_as_null():
    for null_ptr in (0, 1 << 64):
        assert destroy_holder([], null_ptr, 0) == destroy_holder([], None, 0)
        _expect_value_error(lambda p=null_ptr: destroy_holder([], p, 1))
    _expect_value_error(lambda: destroy_holder([], False, 0))
