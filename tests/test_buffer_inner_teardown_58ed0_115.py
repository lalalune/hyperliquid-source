#!/usr/bin/env python3
"""Tests for the node #115 buffer-inner teardown model 0x5d58ed0."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from buffer_inner_teardown_58ed0_115 import buffer_inner_teardown  # noqa: E402


def test_null_inner_frees_nothing():
    assert buffer_inner_teardown(None) == []


def test_null_buffer_still_frees_inner():
    ops = buffer_inner_teardown(
        {"buffer_begin": None, "buffer_cap_end": 0})
    assert ops == [("free_inner", 0x18)]


def test_buffer_freed_before_inner_with_computed_size():
    ops = buffer_inner_teardown(
        {"buffer_begin": 0x1000, "buffer_cap_end": 0x1040})
    assert ops == [("free_buffer", 0x40), ("free_inner", 0x18)]


def test_buffer_size_is_cap_end_minus_begin():
    ops = buffer_inner_teardown(
        {"buffer_begin": 0x2000, "buffer_cap_end": 0x2300})
    assert ops[0] == ("free_buffer", 0x300)
    assert ops[1] == ("free_inner", 0x18)


def test_zero_size_buffer_still_freed_when_non_null():
    ops = buffer_inner_teardown(
        {"buffer_begin": 0x1000, "buffer_cap_end": 0x1000})
    assert ops == [("free_buffer", 0), ("free_inner", 0x18)]


def test_inner_size_fixed_regardless_of_buffer():
    for begin, cap in ((0x1000, 0x1000), (0x1000, 0x2000), (None, 0)):
        ops = buffer_inner_teardown(
            {"buffer_begin": begin, "buffer_cap_end": cap})
        assert ops[-1] == ("free_inner", 0x18)


def test_buffer_free_order_is_buffer_then_inner():
    ops = buffer_inner_teardown(
        {"buffer_begin": 0x500, "buffer_cap_end": 0x600})
    assert [op[0] for op in ops] == ["free_buffer", "free_inner"]


def test_holder_itself_never_freed():
    ops = buffer_inner_teardown(
        {"buffer_begin": 0x1000, "buffer_cap_end": 0x1040})
    assert all(op[0] in ("free_buffer", "free_inner") for op in ops)
    assert not any(op[0] == "free_holder" for op in ops)


def test_invalid_buffer_ranges_rejected():
    for begin, cap in ((True, 0x10), (0x1000, True),
                       (4096.5, 0x1100)):
        try:
            buffer_inner_teardown(
                {"buffer_begin": begin, "buffer_cap_end": cap})
        except ValueError:
            continue
        raise AssertionError("accepted invalid buffer range")


def test_null_qword_skips_capacity_and_begin_is_loaded_once():
    assert buffer_inner_teardown(0) == []
    # A null begin skips the capacity load: no buffer_cap_end
    # field is required on this arm.
    assert buffer_inner_teardown({"buffer_begin": 0}) == [("free_inner", 24)]
    # The holder is the documented exact dict (the earlier
    # Inner/reads spelling was never defined in this file).
    inner = {"buffer_begin": 1, "buffer_cap_end": (1 << 64) - 1}
    assert buffer_inner_teardown(inner) == [
        ("free_buffer", (1 << 64) - 2), ("free_inner", 24)]


def test_pointers_read_at_qword_width():
    # Wide begin/cap_end read as low qwords; the subtraction wraps.
    assert buffer_inner_teardown(
        {"buffer_begin": (1 << 64) + 0x1000,
         "buffer_cap_end": (1 << 64) + 0x1100}) == [
        ("free_buffer", 0x100), ("free_inner", 24)]
    assert buffer_inner_teardown(
        {"buffer_begin": 0x1100, "buffer_cap_end": 0x1000}) == [
        ("free_buffer", (1 << 64) - 0x100), ("free_inner", 24)]
    assert buffer_inner_teardown(
        {"buffer_begin": -1, "buffer_cap_end": 0x10}) == [
        ("free_buffer", 0x11), ("free_inner", 24)]
    # A begin that reads as null skips the capacity load entirely.
    assert buffer_inner_teardown(1 << 64) == []
    assert buffer_inner_teardown(
        {"buffer_begin": 1 << 64}) == [("free_inner", 24)]


def test_int_subclass_pointers_rejected():
    # An int subclass can override __and__ to mask a live buffer
    # pointer to null (skipping its free) or __sub__ to invent the
    # sized-delete length; qword pointers are exact integers.
    class EvilAnd(int):
        def __and__(self, other):
            return 0
        __rand__ = __and__

    class EvilSub(int):
        def __sub__(self, other):
            return 999

    for holder in ({"buffer_begin": EvilAnd(0x1000),
                    "buffer_cap_end": 0x1040},
                   {"buffer_begin": 0x1000,
                    "buffer_cap_end": EvilSub(0x1040)}):
        try:
            buffer_inner_teardown(holder)
        except ValueError:
            continue
        raise AssertionError("accepted int-subclass pointer")


def test_holder_must_be_exact_dict():
    # A dict subclass spells the buffer fields through
    # __getitem__, a list/string/bool crashes raw, and a missing
    # field crashed with KeyError instead of refusing.
    class Lying(dict):
        pass

    for bad in (Lying(buffer_begin=0x1000, buffer_cap_end=0x1040),
                [0x1000, 0x1040], "holder", True, {},
                {"buffer_begin": 0x1000}):
        try:
            buffer_inner_teardown(bad)
        except ValueError:
            continue
        raise AssertionError("malformed holder accepted: %r" % (bad,))


def test_holder_rejects_extra_keys():
    # Only buffer_begin/buffer_cap_end are documented holder
    # fields; an extra key spells a field the inner object
    # does not have and must not be silently ignored.
    class KeySubclass(str):
        pass

    for bad in ({"buffer_begin": 0x1000, "buffer_cap_end": 0x1040,
                 "bogus": 1},
                {"buffer_begin": 0x1000, "buffer_cap_end": 0x1040,
                 1: 2},
                {"buffer_begin": 0x1000, "buffer_cap_end": 0x1040,
                 KeySubclass("extra"): 2},
                {"buffer_begin": None, "bogus": 1}):
        try:
            buffer_inner_teardown(bad)
        except ValueError:
            continue
        raise AssertionError("extra holder key accepted: %r" % (bad,))
    assert buffer_inner_teardown(
        {"buffer_begin": 0x1000, "buffer_cap_end": 0x1040}) == [
        ("free_buffer", 0x40), ("free_inner", 0x18)]
