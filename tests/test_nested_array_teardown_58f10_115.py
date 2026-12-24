#!/usr/bin/env python3
"""Tests for the node #115 nested array teardown model 0x5d58f10."""
import importlib.util
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from nested_array_teardown_58f10_115 import nested_array_teardown  # noqa: E402


def test_null_inner_frees_nothing():
    assert nested_array_teardown(None) == []


def test_null_inner_qword_spellings_free_nothing():
    # The inner pointer is a qword: 0 and 2**64 wrapping to it are
    # the same null inner as None, as in the 0x5d58ed0/0x5d58fb0
    # sibling models. A bool or an int subclass masking to zero
    # cannot spell it.
    assert nested_array_teardown(0) == []
    assert nested_array_teardown(1 << 64) == []

    class LyingZero(int):
        def __and__(self, other):
            return 0

    _expect_value_error(lambda: nested_array_teardown(False))
    _expect_value_error(lambda: nested_array_teardown(LyingZero(0x1000)))
    _expect_value_error(lambda: nested_array_teardown(0x1000))


def test_empty_array_heap_buffer():
    ops = nested_array_teardown(
        {"elements": [], "begin_nonnull": True, "buffer_bytes": 24})
    assert ops == [("free_buffer", 24), ("free_inner", 0x18)]


def test_empty_array_null_begin_skips_buffer_free():
    ops = nested_array_teardown(
        {"elements": [], "begin_nonnull": False, "buffer_bytes": 0})
    assert ops == [("free_inner", 0x18)]
    assert not any(op[0] == "free_buffer" for op in ops)


def test_null_element_skipped():
    ops = nested_array_teardown(
        {"elements": [None], "begin_nonnull": True, "buffer_bytes": 8})
    assert ops == [("free_buffer", 8), ("free_inner", 0x18)]


def test_inline_string_skips_string_free():
    ops = nested_array_teardown(
        {"elements": [{"string_alloc": False, "capacity": 7}],
         "begin_nonnull": True, "buffer_bytes": 8})
    assert ops == [("free_element", 0x20), ("free_buffer", 8), ("free_inner", 0x18)]
    assert not any(op[0] == "free_string" for op in ops)


def test_allocated_string_freed_with_capacity_plus_one():
    ops = nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": 15}],
         "begin_nonnull": True, "buffer_bytes": 8})
    assert ops[0] == ("free_string", 16)
    assert ops[1] == ("free_element", 0x20)


def test_two_elements_order_and_buffer_last():
    ops = nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": 3},
                      {"string_alloc": False, "capacity": 0}],
         "begin_nonnull": True, "buffer_bytes": 16})
    assert ops == [("free_string", 4), ("free_element", 0x20),
                   ("free_element", 0x20),
                   ("free_buffer", 16), ("free_inner", 0x18)]


def test_inner_free_always_last():
    ops = nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": 0}],
         "begin_nonnull": True, "buffer_bytes": 8})
    assert ops[-1] == ("free_inner", 0x18)


def _expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_capacities_and_buffer_read_at_native_qword_width():
    ops = nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": (1 << 64) + 7},
                      {"string_alloc": True, "capacity": -1},
                      {"string_alloc": False, "capacity": "junk"}],
         "begin_nonnull": True, "buffer_bytes": (1 << 64) + 0x40})
    assert ("free_string", 8) in ops, ops
    assert ("free_string", 0) in ops, ops
    assert ("free_buffer", 0x40) in ops, ops
    _expect_value_error(lambda: nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": True}],
         "begin_nonnull": True, "buffer_bytes": 0}))
    _expect_value_error(lambda: nested_array_teardown(
        {"elements": [], "begin_nonnull": True, "buffer_bytes": True}))


def test_null_begin_with_elements_is_rejected():
    _expect_value_error(lambda: nested_array_teardown(
        {"elements": [None], "begin_nonnull": False, "buffer_bytes": 0}))


def test_bool_buffer_bytes_is_rejected():
    _expect_value_error(lambda: nested_array_teardown(
        {"elements": [], "begin_nonnull": True, "buffer_bytes": True}))


def test_bool_string_capacity_is_rejected():
    _expect_value_error(lambda: nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": True}],
         "begin_nonnull": True, "buffer_bytes": 8}))


def test_capacity_addition_wraps_and_inline_capacity_is_unread():
    ops = nested_array_teardown({
        "elements": [{"string_alloc": True, "capacity": (1 << 64) - 1},
                     {"string_alloc": False}],
        "begin_nonnull": True, "buffer_bytes": 16})
    assert ops == [("free_string", 0), ("free_element", 32),
                   ("free_element", 32), ("free_buffer", 16), ("free_inner", 24)]


def test_begin_reload_only_after_walk_and_null_skips_capacity():
    # The holder must be an exact dict, so the begin load is traced at
    # the model's reader. buffer_bytes is absent: reading it refuses.
    def begin_nonnull(holder):
        assert holder == {"elements": elements}
        reads.append("begin_nonnull")
        return next(values)

    for elements, sequence in (([], [False]), ([None], [True, False])):
        reads, values = [], iter(sequence)
        with mock.patch.dict(nested_array_teardown.__globals__,
                             {"_begin_nonnull": begin_nonnull}):
            assert nested_array_teardown(
                {"elements": elements}) == [("free_inner", 24)]
        assert reads == ["begin_nonnull"] * len(sequence)


def test_exact_shapes_refused():
    class D(dict):
        pass

    def holder(elements):
        return {"elements": elements, "begin_nonnull": True,
                "buffer_bytes": 16}

    for elements, label in [
        ("ab", "string elements did not raise"),
        ({"a": None}, "dict elements did not raise"),
        ([D(string_alloc=False)], "dict-subclass element did not raise"),
        ([{"string_alloc": 1, "capacity": 3}],
         "int string_alloc did not raise"),
        ([{"string_alloc": 0}], "zero string_alloc did not raise"),
    ]:
        try:
            nested_array_teardown(holder(elements))
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_element_and_holder_shapes_refused():
    class S(str):
        pass

    def holder(elements):
        return {"elements": elements, "begin_nonnull": True,
                "buffer_bytes": 8}

    for fn, label in [
        (lambda: nested_array_teardown(holder(
            [{"string_alloc": False, "capacity": 0, "x": 1}])),
         "extra element field did not raise"),
        (lambda: nested_array_teardown(holder([{"capacity": 0}])),
         "missing string_alloc did not raise"),
        (lambda: nested_array_teardown(holder(
            [{S("string_alloc"): False}])),
         "str-subclass element key did not raise"),
        (lambda: nested_array_teardown(holder(
            [{"string_alloc": True}])),
         "missing capacity did not raise"),
        (lambda: nested_array_teardown([]),
         "non-map holder did not raise"),
        (lambda: nested_array_teardown({"begin_nonnull": True}),
         "missing elements did not raise"),
        (lambda: nested_array_teardown(
            {"elements": [], "buffer_bytes": 8}),
         "missing begin_nonnull did not raise"),
        (lambda: nested_array_teardown(
            {"elements": [], "begin_nonnull": True}),
         "missing buffer_bytes did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


import unittest as _unittest_2045
def _pinned_constants_refused_2045():
    # ELEMENT_SIZE rebound to 0x28 silently changed the element sized-
    # delete size; ELEMENT_SIZE deleted was never read on the empty arm.
    import nested_array_teardown_58f10_115 as mod
    names = ('ELEMENT_SIZE', 'INNER_SIZE', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.nested_array_teardown({'elements': [{'string_alloc': True, 'capacity': 15}], 'begin_nonnull': True, 'buffer_bytes': 32})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.ELEMENT_SIZE = 0x28
        try:
            refused()
        finally:
            mod.ELEMENT_SIZE = saved['ELEMENT_SIZE']
        del mod.ELEMENT_SIZE
        try:
            refused()
        finally:
            mod.ELEMENT_SIZE = saved['ELEMENT_SIZE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.nested_array_teardown(
        {'elements': [{'string_alloc': True,
                       'capacity': 15}],
         'begin_nonnull': True,
         'buffer_bytes': 32}) == [
        ('free_string', 16), ('free_element', 0x20),
        ('free_buffer', 32), ('free_inner', 0x18)]
    assert mod.nested_array_teardown(
        {'elements': [], 'begin_nonnull': False}) == [
        ('free_inner', 0x18)]
    assert mod.nested_array_teardown(None) == []



class PinnedConstantsRefused2045(_unittest_2045.TestCase):
    def test_pinned_constants_refused_2045(self):
        _pinned_constants_refused_2045()
