#!/usr/bin/env python3
"""Tests for the node #115 list teardown model 0x5d596f0."""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from list_teardown_596f0_115 import list_teardown  # noqa: E402


def test_empty_list_inline_buffer():
    assert list_teardown(
        {"nodes": 0, "count": 0, "buffer_inline": True}) == [
        ("memset_buffer", 0), ("clear_list_slots",)]


def test_empty_list_heap_buffer():
    assert list_teardown(
        {"nodes": 0, "count": 3, "buffer_inline": False}) == [
        ("memset_buffer", 24), ("clear_list_slots",),
        ("free_buffer", 24)]


def test_two_nodes_heap_buffer_order():
    ops = list_teardown({"nodes": 2, "count": 2, "buffer_inline": False})
    assert ops == [
        ("free_node", 0x18), ("free_node", 0x18),
        ("memset_buffer", 16), ("clear_list_slots",),
        ("free_buffer", 16)]


def test_single_node_inline_buffer_no_free():
    ops = list_teardown({"nodes": 1, "count": 4, "buffer_inline": True})
    assert ops == [
        ("free_node", 0x18), ("memset_buffer", 32),
        ("clear_list_slots",)]
    assert not any(op[0] == "free_buffer" for op in ops)


def test_memset_size_is_count_times_eight():
    ops = list_teardown({"nodes": 0, "count": 5, "buffer_inline": False})
    assert ops[0] == ("memset_buffer", 40)
    assert ops[-1] == ("free_buffer", 40)


def test_free_size_equals_memset_size():
    ops = list_teardown({"nodes": 3, "count": 7, "buffer_inline": False})
    memset = [op for op in ops if op[0] == "memset_buffer"][0]
    freed = [op for op in ops if op[0] == "free_buffer"][0]
    assert memset[1] == freed[1] == 56


def test_heap_buffer_zero_count_frees_zero():
    assert list_teardown(
        {"nodes": 0, "count": 0, "buffer_inline": False}) == [
        ("memset_buffer", 0), ("clear_list_slots",),
        ("free_buffer", 0)]


def test_node_frees_precede_buffer_phase():
    ops = list_teardown({"nodes": 4, "count": 1, "buffer_inline": False})
    node_frees = [i for i, op in enumerate(ops) if op[0] == "free_node"]
    memset_at = [i for i, op in enumerate(ops)
                 if op[0] == "memset_buffer"][0]
    assert node_frees == [0, 1, 2, 3]
    assert all(i < memset_at for i in node_frees)


def test_negative_or_fractional_counts_are_rejected():
    for holder in ({"nodes": -1, "count": 0, "buffer_inline": True},
                   {"nodes": True, "count": 1, "buffer_inline": True},
                   {"nodes": 0, "count": 1.5, "buffer_inline": False},
                   {"nodes": 0, "count": True, "buffer_inline": False}):
        try:
            list_teardown(holder)
        except ValueError:
            continue
        raise AssertionError("accepted %r" % (holder,))


def test_count_read_at_native_qword_width():
    assert list_teardown(
        {"nodes": 1, "count": 1 << 64, "buffer_inline": False}) == [
        ("free_node", 0x18), ("memset_buffer", 0), ("clear_list_slots",),
        ("free_buffer", 0)]
    assert list_teardown(
        {"nodes": 0, "count": -1, "buffer_inline": False}) == [
        ("memset_buffer", 0xFFFFFFFFFFFFFFF8), ("clear_list_slots",),
        ("free_buffer", 0xFFFFFFFFFFFFFFF8)]


def test_buffer_size_wraps_at_qword_width():
    # count * 8 is a 64-bit register computation: 2**61 elements wrap
    # the memset/free size to zero, they do not produce a 2**64 size.
    assert list_teardown(
        {"nodes": 0, "count": 1 << 61, "buffer_inline": False}) == [
        ("memset_buffer", 0), ("clear_list_slots",), ("free_buffer", 0)]


def test_non_bool_buffer_inline_is_rejected():
    # buffer_inline is documented as a bool; truthiness would treat the
    # string "false" as inline (omitting free_buffer) and 0/None as heap.
    for value in ("false", 0, 1, None):
        try:
            list_teardown({"nodes": 0, "count": 1, "buffer_inline": value})
        except ValueError:
            continue
        raise AssertionError("accepted buffer_inline=%r" % (value,))


def test_exact_shapes_refused():
    class Q(int):
        pass

    class D(dict):
        pass

    for holder, label in [
        ({"nodes": Q(1), "count": 0, "buffer_inline": True},
         "int-subclass nodes did not raise"),
        (D(nodes=0, count=0, buffer_inline=True),
         "dict-subclass holder did not raise"),
    ]:
        try:
            list_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_holder_keys_refused():
    class S(str):
        pass

    for holder, label in [
        ({"nodes": 0, "count": 0, "buffer_inline": True, "x": 1},
         "extra holder field did not raise"),
        ({"nodes": 0, "buffer_inline": True},
         "missing count did not raise"),
        ({S("nodes"): 0, "count": 0, "buffer_inline": True},
         "str-subclass holder key did not raise"),
    ]:
        try:
            list_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_bad_count_refused_before_node_walk():
    # The count spelling is refused before the per-node op list
    # is materialised, so a huge chain length cannot turn a
    # malformed holder into a hang/OOM instead of a refusal.
    for holder in ({"nodes": (1 << 64) - 1, "count": True,
                    "buffer_inline": False},
                   {"nodes": 3, "count": "2",
                    "buffer_inline": True}):
        try:
            list_teardown(holder)
        except ValueError:
            continue
        raise AssertionError("accepted %r" % (holder,))


import unittest as _unittest_2015
def _pinned_constants_refused_2015():
    # NODE_SIZE rebound to 0x20 silently changed the sized-delete size;
    # NODE_SIZE deleted was never read on the empty-list arm.
    import list_teardown_596f0_115 as mod
    names = ('NODE_SIZE', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.list_teardown({'nodes': 1, 'count': 2, 'buffer_inline': False})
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
        mod.NODE_SIZE = 0x20
        try:
            refused()
        finally:
            mod.NODE_SIZE = saved['NODE_SIZE']
        del mod.NODE_SIZE
        try:
            refused()
        finally:
            mod.NODE_SIZE = saved['NODE_SIZE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.list_teardown(
        {'nodes': 2, 'count': 2,
         'buffer_inline': False}) == [
        ('free_node', 0x18), ('free_node', 0x18),
        ('memset_buffer', 16), ('clear_list_slots',),
        ('free_buffer', 16)]
    assert mod.list_teardown(
        {'nodes': 0, 'count': 0,
         'buffer_inline': True}) == [
        ('memset_buffer', 0), ('clear_list_slots',)]



class PinnedConstantsRefused2015(_unittest_2015.TestCase):
    def test_pinned_constants_refused_2015(self):
        _pinned_constants_refused_2015()
