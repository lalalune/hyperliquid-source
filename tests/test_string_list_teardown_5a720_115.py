#!/usr/bin/env python3
"""Tests for the node #115 string-list teardown model."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from string_list_teardown_5a720_115 import (  # noqa: E402
    destroy_holder, destroy_node, dispose_string, empty_node)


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


def test_string_short_form_rule():
    assert dispose_string({"inline": True, "capacity": 15}) is None
    assert dispose_string({"inline": False, "capacity": 15}) == 16
    assert dispose_string({"inline": False, "capacity": 0}) == 1


def test_node_disposes_a_before_b_then_frees_node():
    node = {"a": {"inline": False, "capacity": 7},
            "b": {"inline": False, "capacity": 3}}
    assert destroy_node(node) == [
        ("free_string", "a", 8), ("free_string", "b", 4),
        ("free_node", 0x68)]


def test_node_with_inline_strings_only_frees_node():
    assert destroy_node(empty_node()) == [("free_node", 0x68)]


def test_two_nodes_run_in_list_order():
    first = {"a": {"inline": False, "capacity": 1},
             "b": {"inline": True, "capacity": 0}}
    assert destroy_holder([first, empty_node()], "heap", 1) == [
        ("free_string", "a", 2), ("free_node", 0x68),
        ("free_node", 0x68), ("memset_buffer", 8),
        ("zero_fields", ["+0x10", "+0x18"]), ("free_buffer", 8)]


def test_holder_itself_never_freed():
    ops = destroy_holder([empty_node()], "heap", 1)
    assert all(op[0] != "free_holder" for op in ops)


def test_fields_read_at_qword_width():
    node = {"a": {"inline": False, "capacity": (1 << 64) + 7},
            "b": {"inline": False, "capacity": -1}}
    assert destroy_node(node) == [("free_string", "a", 8),
                                  ("free_string", "b", 0),
                                  ("free_node", 0x68)]
    # Short-form capacity is never read.
    node = {"a": {"inline": True, "capacity": True},
            "b": {"inline": True, "capacity": "x"}}
    assert destroy_node(node) == [("free_node", 0x68)]
    # count * 8 wraps; a count reading as zero pairs with null begin.
    assert destroy_holder([], "heap", 1 << 61) == [
        ("memset_buffer", 0), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 0)]
    assert destroy_holder([], None, 1 << 64)[0] == ("memset_buffer", 0)
    try:
        destroy_holder([], "heap", True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool count accepted")

def test_exact_shapes_refused():
    class Q(int):
        pass

    class D(dict):
        pass

    class S(str):
        pass

    for fn, label in [
        (lambda: dispose_string({"inline": False, "capacity": Q(15)}),
         "int-subclass capacity did not raise"),
        (lambda: destroy_holder([], "heap", Q(3)),
         "int-subclass count did not raise"),
        (lambda: dispose_string(D(inline=False, capacity=15)),
         "dict-subclass string did not raise"),
        (lambda: destroy_node(D(empty_node())),
         "dict-subclass node did not raise"),
        (lambda: destroy_holder("abc", "heap", 1),
         "string nodes did not raise"),
        (lambda: destroy_holder([], S("heap"), 1),
         "str-subclass begin did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_node_and_string_key_sets():
    good = {"inline": True, "capacity": 0}
    for bad in ({"a": good}, {"b": good},
                {"a": good, "b": good, "c": good},
                {"a": good, "b": good, 1: good}):
        try:
            destroy_node(bad)
        except ValueError:
            continue
        raise AssertionError("malformed node accepted: %r" % (bad,))
    for bad in ({}, {"capacity": 3}, {"inline": False},
                {"inline": True, "capacity": 0, "extra": 1},
                {"inline": True, 1: 0}):
        try:
            dispose_string(bad)
        except ValueError:
            continue
        raise AssertionError("malformed string accepted: %r" % (bad,))
    # Short-form capacity stays unread, present or absent.
    assert dispose_string({"inline": True}) is None
    assert dispose_string({"inline": True, "capacity": "x"}) is None
    assert destroy_node({"a": {"inline": True},
                         "b": {"inline": False, "capacity": 3}}) == [
        ("free_string", "b", 4), ("free_node", 0x68)]


def test_surrogate_refusal_text_stays_utf8_1815():
    # A lone-surrogate operand refuses with ValueError whose text
    # is exact UTF-8: the operand is no longer embedded by %r.
    for make in (lambda: dispose_string(
                     {"inline": False, "capacity": "\ud800"}),
                 lambda: dispose_string({"\ud800": True}),
                 lambda: destroy_node({"a": {"inline": True},
                                        "\ud800": {"inline": True}}),
                 lambda: destroy_holder("\ud800", "heap", 1),
                 lambda: destroy_holder([], "heap", "\ud800")):
        try:
            make()
        except ValueError as exc:
            assert "\ud800" not in str(exc)
            str(exc).encode("utf-8")
        else:
            raise AssertionError("surrogate operand accepted")
    assert dispose_string({"inline": False, "capacity": 15}) == 16
    assert destroy_holder([], "heap", 1) == [
        ("memset_buffer", 8), ("zero_fields", ["+0x10", "+0x18"]),
        ("free_buffer", 8)]


def test_shared_heap_string_or_node_refused():
    # A and B are distinct embedded strings: one heap dict in
    # both slots freed the same allocation twice, as did the
    # same node dict twice in the list (a cycle in the binary).
    shared = {"inline": False, "capacity": 7}
    for make in (lambda: destroy_node({"a": shared, "b": shared}),
                 lambda: destroy_holder(
                     [{"a": shared, "b": {"inline": True}},
                      {"a": {"inline": True}, "b": shared}],
                     "heap", 1)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("shared heap string accepted")
    node = {"a": {"inline": False, "capacity": 7},
            "b": {"inline": True}}
    try:
        destroy_holder([node, node], "heap", 1)
    except ValueError:
        pass
    else:
        raise AssertionError("shared node accepted")
    # Distinct equal heap dicts and a shared inline dict stay
    # valid: they are distinct strings / free nothing.
    assert destroy_node(
        {"a": {"inline": False, "capacity": 7},
         "b": {"inline": False, "capacity": 7}}) == [
        ("free_string", "a", 8), ("free_string", "b", 8),
        ("free_node", 0x68)]
    inline = {"inline": True}
    assert destroy_node({"a": inline, "b": inline}) == [
        ("free_node", 0x68)]
