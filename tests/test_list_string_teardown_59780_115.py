#!/usr/bin/env python3
"""Tests for tools/list_string_teardown_59780_115.py.

Run directly (pytest is not installed on this VM):
    python3 -c "import tests.test_list_string_teardown_59780_115 as t; ..."
or via the packet checker research/work-items/RE-001-list-string-teardown-59780-115/verify.py,
which invokes every test_ function here.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from list_string_teardown_59780_115 import list_string_teardown


def _holder(nodes, buffer, count):
    return {"nodes": nodes, "buffer": buffer, "count": count}


SHORT = ("short",)


def _heap(cap):
    return ("heap", cap)


def test_empty_list_heap_buffer():
    ops = list_string_teardown(_holder([], "heap", 3))
    assert ops == [("memset_buffer", 24), ("zero_slots", (0x10, 0x18)),
                   ("free_buffer", 24)], ops


def test_empty_list_inline_buffer():
    ops = list_string_teardown(_holder([], "inline", 2))
    assert ops == [("memset_buffer", 16), ("zero_slots", (0x10, 0x18)),
                   "return_inline_buffer"], ops


def test_single_short_node():
    ops = list_string_teardown(_holder([SHORT], "heap", 1))
    assert ops == [(0, "skip_string"), (0, "free_node", 0x38),
                   ("memset_buffer", 8), ("zero_slots", (0x10, 0x18)),
                   ("free_buffer", 8)], ops


def test_single_heap_node_size():
    # A heap string frees (pointer, capacity + 1); the node frees 0x38.
    ops = list_string_teardown(_holder([_heap(0x0F)], "heap", 0))
    assert ops[0] == (0, "free_string", 0x10), ops
    assert ops[1] == (0, "free_node", 0x38), ops
    assert ops[-1] == ("free_buffer", 0), ops


def test_zero_capacity_heap_string():
    ops = list_string_teardown(_holder([_heap(0)], "heap", 1))
    assert (0, "free_string", 1) in ops, ops


def test_node_order_head_to_tail():
    ops = list_string_teardown(
        _holder([_heap(0x03), SHORT, _heap(0x07)], "heap", 2))
    assert ops[0] == (0, "free_string", 0x04), ops
    assert ops[2] == (1, "skip_string"), ops
    assert ops[4] == (2, "free_string", 0x08), ops
    # Buffer ops come only after every node is freed.
    assert ops[6] == ("memset_buffer", 16), ops
    assert ops[-1] == ("free_buffer", 16), ops


def test_buffer_ops_after_last_node():
    ops = list_string_teardown(_holder([SHORT, SHORT], "inline", 4))
    assert ops[:4] == [(0, "skip_string"), (0, "free_node", 0x38),
                       (1, "skip_string"), (1, "free_node", 0x38)], ops
    assert ops[4:] == [("memset_buffer", 32),
                       ("zero_slots", (0x10, 0x18)),
                       "return_inline_buffer"], ops


def test_count_scales_buffer_size():
    ops = list_string_teardown(_holder([], "heap", 6))
    assert ("memset_buffer", 48) in ops, ops
    assert ("free_buffer", 48) in ops, ops


def _expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_capacities_and_count_read_at_native_qword_width():
    ops = list_string_teardown(_holder([_heap((1 << 64) + 7)], "heap", 1 << 64))
    assert ops[0] == (0, "free_string", 8), ops
    assert ops[-1] == ("free_buffer", 0), ops
    ops = list_string_teardown(_holder([_heap(-1)], "heap", -1))
    assert ops[0] == (0, "free_string", 0), ops
    assert ("memset_buffer", 0xFFFFFFFFFFFFFFF8) in ops, ops
    _expect_value_error(lambda: list_string_teardown(_holder([_heap(True)], "heap", 0)))
    _expect_value_error(lambda: list_string_teardown(_holder([], "heap", True)))


def test_fractional_count_is_rejected():
    _expect_value_error(lambda: list_string_teardown(_holder([], "heap", 1.5)))


def test_unknown_buffer_kind_is_rejected():
    _expect_value_error(lambda: list_string_teardown(_holder([], "inlnie", 1)))


def test_bool_heap_capacity_is_rejected():
    _expect_value_error(
        lambda: list_string_teardown(_holder([_heap(True)], "heap", 1)))


def test_unknown_string_field_kind_is_rejected():
    _expect_value_error(
        lambda: list_string_teardown(_holder([("shrot", 3)], "heap", 1)))


def test_capacity_plus_one_wraps_in_rsi():
    assert list_string_teardown(_holder([_heap((1 << 64) - 1)], "inline", 1))[0] == (
        0, "free_string", 0)


def test_count_and_pointer_reload_after_clear():
    # The memset size and the buffer exit follow the stored
    # count/buffer after the node walk. The holder is the plain
    # dict: a dict subclass answering different count/buffer
    # values on the post-clear reloads is refused (see
    # test_exact_shapes_refused).
    ops = list_string_teardown(_holder([SHORT], "heap", 3))
    assert ops[-3:] == [("memset_buffer", 24), ("zero_slots", (0x10, 0x18)),
                        ("free_buffer", 24)]
    ops = list_string_teardown(_holder([SHORT], "inline", 5))
    assert ops[-3:] == [("memset_buffer", 40), ("zero_slots", (0x10, 0x18)),
                        "return_inline_buffer"]


def test_exact_shapes_refused():
    class S(str):
        pass

    class Lying(dict):
        pass

    for holder, label in [
        (Lying(nodes=[], buffer="heap", count=0),
         "dict-subclass holder did not raise"),
        (["nodes"], "list holder did not raise"),
        ("holder", "string holder did not raise"),
        (True, "bool holder did not raise"),
        ({}, "missing nodes did not raise"),
        ({"nodes": []}, "missing count did not raise"),
        ({"nodes": [], "count": 0}, "missing buffer did not raise"),
        (_holder({SHORT: 1}, "heap", 0), "dict nodes did not raise"),
        (_holder((SHORT,), "heap", 0), "tuple nodes did not raise"),
        (_holder([["heap", 3]], "heap", 0),
         "list string field did not raise"),
        (_holder([("heap", 3, 4)], "heap", 0),
         "overlong heap field did not raise"),
        (_holder([("short", 3)], "heap", 0),
         "overlong short field did not raise"),
        (_holder([], S("heap"), 0), "str-subclass buffer did not raise"),
    ]:
        try:
            list_string_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_holder_keys_and_early_buffer_validation():
    class S(str):
        pass

    for holder, label in [
        ({"nodes": [], "buffer": "heap", "count": 0, "x": 1},
         "extra holder field did not raise"),
        ({"nodes": [], "buffer": "heap", "count": 0, 1: 1},
         "non-str holder key did not raise"),
        ({"nodes": [], "buffer": "heap", "count": 0, S("x"): 1},
         "str-subclass holder key did not raise"),
        # A malformed count/buffer refuses even when the chain
        # itself is well-formed, before its ops are built.
        (_holder([SHORT] * 3, "heap", True),
         "bool count with nodes did not raise"),
        (_holder([SHORT] * 3, "inlnie", 0),
         "unknown buffer with nodes did not raise"),
    ]:
        try:
            list_string_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_non_str_holder_key_refused_without_comparing_it():
    # A non-str key is refused by type before set(holder) is
    # compared with the field-name set, so a key whose hash
    # collides with "nodes" cannot have an exploding __eq__
    # invoked by that comparison and escape as RuntimeError
    # instead of the documented ValueError refusal.
    class Evil:
        def __hash__(self):
            return hash("nodes")

        def __eq__(self, other):
            raise RuntimeError("eq exploded")

    _expect_value_error(lambda: list_string_teardown(
        {Evil(): [], "buffer": "heap", "count": 0}))
    # Controls unchanged.
    assert list_string_teardown(_holder([], "heap", 3)) == [
        ("memset_buffer", 24), ("zero_slots", (0x10, 0x18)),
        ("free_buffer", 24)]
