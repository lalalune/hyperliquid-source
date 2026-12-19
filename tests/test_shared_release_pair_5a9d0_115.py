#!/usr/bin/env python3
"""Tests for the node #115 shared-release pair model 0x5d5a9d0.

Each test pins one observable of the routine: the drain order
of the counted array, the forward order and end reset of the
vector, the plain versus atomic decrement selection, the
destroy-helper call at old count 1, the sentinel path, null
controls, and the empty-collection exits.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from shared_release_pair_5a9d0_115 import (  # noqa: E402
    DESTROY_HELPER, release_control, release_counted_array,
    release_holder, release_vector)


def test_counted_array_drains_last_to_first():
    ops, final = release_counted_array(3, [5, 1, 2], True)
    assert final == 0
    assert ops == [("decrement_plain", 2),
                   ("decrement_plain", 1),
                   ("call_destroy_helper", DESTROY_HELPER),
                   ("decrement_plain", 5)]


def test_counted_array_empty_skips():
    ops, final = release_counted_array(0, [], True)
    assert (ops, final) == ([], 0)


def test_vector_forward_order_and_end_reset():
    ops = release_vector([2, 1], False)
    assert ops == [("decrement_atomic", 2),
                   ("decrement_atomic", 1),
                   ("call_destroy_helper", DESTROY_HELPER),
                   ("reset_end_to_begin",)]


def test_vector_empty_leaves_end_unchanged():
    assert release_vector([], True) == []


def test_plain_vs_atomic_selection():
    assert release_control(3, True) == [("decrement_plain", 3)]
    assert release_control(3, False) == [("decrement_atomic", 3)]


def test_sentinel_path():
    assert release_control(0x100000001, True) == [
        ("zero_count",), ("call_vtable_slot_0x10",),
        ("call_vtable_slot_0x18",)]


def test_null_controls_skipped():
    ops, final = release_counted_array(2, [None, 1], True)
    assert ops == [("decrement_plain", 1),
                   ("call_destroy_helper", DESTROY_HELPER),
                   ("skip_null",)]
    assert final == 0
    assert release_vector([None, 2], True) == [
        ("skip_null",), ("decrement_plain", 2),
        ("reset_end_to_begin",)]


def test_holder_end_to_end():
    ops, final = release_holder(1, [1], [2], False)
    assert final == 0
    assert ops == [("decrement_atomic", 1),
                   ("call_destroy_helper", DESTROY_HELPER),
                   ("decrement_atomic", 2),
                   ("reset_end_to_begin",)]


def test_counts_read_at_native_width():
    sentinel_ops = [("zero_count",), ("call_vtable_slot_0x10",),
                    ("call_vtable_slot_0x18",)]
    # control+0x08 is a qword for the sentinel compare
    # (cmp %r12,%rax at 0x5d5aa3e / 0x5d5aac1).
    assert release_control(0x100000001 + (1 << 64), True) == sentinel_ops
    assert release_control(0x100000001 - (1 << 64), False) == sentinel_ops
    # The decrement and destroy check read only the low dword
    # (mov 0x8(%rbx),%eax; cmp $0x1,%eax at 0x5d5aa00..0x5d5aa0c,
    # lock xadd %eax at 0x5d5aa58): a low dword of 1 destroys
    # whatever the high dword holds, except the sentinel itself.
    assert release_control((2 << 32) | 1, True) == [
        ("decrement_plain", (2 << 32) | 1),
        ("call_destroy_helper", DESTROY_HELPER)]
    assert release_control((2 << 32) | 1, False) == [
        ("decrement_atomic", (2 << 32) | 1),
        ("call_destroy_helper", DESTROY_HELPER)]
    assert release_control(1 + (1 << 64), True) == [
        ("decrement_plain", 1),
        ("call_destroy_helper", DESTROY_HELPER)]
    assert release_control(2 + (1 << 64), True) == [
        ("decrement_plain", 2)]
    assert release_control(1 << 32, True) == [
        ("decrement_plain", 1 << 32)]
    # holder+0x00 is a qword count (mov (%rdi),%rax at 0x5d5a9ef,
    # sub $0x1,%rax at 0x5d5aa17).
    assert release_counted_array(1 << 64, [], True) == ([], 0)
    assert release_counted_array(-(1 << 64), [], True) == ([], 0)
    ops, final = release_counted_array((1 << 64) + 2, [5, 1], True)
    assert final == 0
    assert ops == [("decrement_plain", 1),
                   ("call_destroy_helper", DESTROY_HELPER),
                   ("decrement_plain", 5)]

def test_flag_byte_and_count_exactness():
    # The flag is one byte: 256 reads zero (atomic), 257 nonzero.
    assert release_control(5, 256) == [("decrement_atomic", 5)]
    assert release_control(5, 257) == [("decrement_plain", 5)]
    # Null control leaves the flag unread.
    assert release_control(None, "unread") == [("skip_null",)]
    # Bool counts must not alias 1 / a one-element array.
    for fn in (lambda: release_control(True, True),
               lambda: release_counted_array(True, [5], True),
               lambda: release_control(5, 1.5)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact field not refused")


def test_lying_control_lists_refused():
    # A list subclass could spell a control through
    # __getitem__/__iter__, or report itself empty through
    # __bool__ after releasing so the end reset is swallowed.
    class LyingList(list):
        def __getitem__(self, index):
            return 1

        def __iter__(self):
            return iter([1])

        def __bool__(self):
            return False

    for fn in (lambda: release_counted_array(1, LyingList(), True),
               lambda: release_vector(LyingList(), True),
               lambda: release_holder(1, [1], LyingList(), True),
               lambda: release_holder(1, LyingList(), [1], True),
               # A short array refuses before any release,
               # rather than draining part-way and faulting.
               lambda: release_counted_array(3, [5, 1], True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("lying/short controls accepted")
    # A zero holder count skips the counted phase and leaves
    # its controls unread, exactly like the empty array.
    assert release_counted_array(0, "unread", True) == ([], 0)
    assert release_counted_array(1 << 64, "unread", True) == ([], 0)
