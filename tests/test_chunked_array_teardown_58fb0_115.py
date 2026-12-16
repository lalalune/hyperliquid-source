#!/usr/bin/env python3
"""Tests for the node #115 chunked array teardown model 0x5d58fb0."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from chunked_array_teardown_58fb0_115 import chunked_array_teardown  # noqa: E402


def test_null_inner_frees_nothing():
    assert chunked_array_teardown(None) == []


def test_empty_slot_range_still_frees_inner():
    ops = chunked_array_teardown({"inner_count": 3, "slots": []})
    assert ops == [("free_inner", 24)]


def test_one_slot_chunk_then_inner():
    ops = chunked_array_teardown({"inner_count": 1, "slots": ["a"]})
    assert ops == [("free_chunk", 0x200), ("free_inner", 8)]


def test_three_slots_in_order_inner_last():
    ops = chunked_array_teardown(
        {"inner_count": 2, "slots": ["a", "b", "c"]})
    assert ops == [("free_chunk", 0x200), ("free_chunk", 0x200),
                   ("free_chunk", 0x200), ("free_inner", 16)]


def test_chunk_size_fixed_regardless_of_slot():
    ops = chunked_array_teardown(
        {"inner_count": 0, "slots": ["x", "y"]})
    assert ops[0] == ("free_chunk", 0x200)
    assert ops[1] == ("free_chunk", 0x200)


def test_zero_inner_count_still_calls_inner_free():
    ops = chunked_array_teardown({"inner_count": 0, "slots": []})
    assert ops == [("free_inner", 0)]


def test_inner_size_is_count_times_eight():
    ops = chunked_array_teardown({"inner_count": 5, "slots": []})
    assert ops == [("free_inner", 40)]


def test_holder_itself_never_freed():
    ops = chunked_array_teardown({"inner_count": 1, "slots": ["a"]})
    assert all(op[0] in ("free_chunk", "free_inner") for op in ops)
    assert not any(op[0] == "free_holder" for op in ops)


def test_negative_inner_count_wraps_at_qword_width():
    # inner_count is a qword: -1 reads as 2**64 - 1, and the
    # tail size count * 8 wraps modulo 2**64.
    assert chunked_array_teardown({"inner_count": -1, "slots": []}) == [
        ("free_inner", (1 << 64) - 8)]
    assert chunked_array_teardown(
        {"inner_count": (1 << 64) + 3, "slots": []}) == [
        ("free_inner", 24)]
    assert chunked_array_teardown(1 << 64) == []


def test_fractional_inner_count_is_rejected():
    try:
        chunked_array_teardown({"inner_count": 1.5, "slots": []})
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_count_read_once_after_all_chunks():
    reads = []

    class Holder(dict):
        def __getitem__(self, field):
            reads.append(field)
            return super().__getitem__(field)

    def slots():
        yield None
        reads.append("end")

    holder = Holder(slots=slots(), inner_count=(1 << 61) + 3)
    ops = chunked_array_teardown(holder)
    assert ops == [("free_chunk", 0x200), ("free_inner", 24)]
    assert reads == ["slots", "end", "inner_count"]


def test_exact_count_and_slot_range_spellings():
    class EvilAnd(int):
        def __and__(self, other):
            return 999

    class SubInt(int):
        pass

    for bad_count in (EvilAnd(3), SubInt(3)):
        try:
            chunked_array_teardown({"inner_count": bad_count, "slots": []})
        except ValueError:
            pass
        else:
            raise AssertionError("subclass inner_count accepted")
    for bad_slots in ("abc", b"abc", {"a": 1, "b": 2}, {"a", "b"}):
        try:
            chunked_array_teardown({"inner_count": 1, "slots": bad_slots})
        except ValueError:
            pass
        else:
            raise AssertionError(f"fake slot range accepted: {bad_slots!r}")
    # Genuine spellings still walk in order.
    assert chunked_array_teardown({"inner_count": 1, "slots": ["a"]}) == [
        ("free_chunk", 0x200), ("free_inner", 8)]
