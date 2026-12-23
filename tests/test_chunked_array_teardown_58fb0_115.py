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
    # Every slot chunk is freed before the inner tail free, and
    # the count is read at qword width ((1 << 61) + 3 wraps to a
    # 24-byte tail). The holder/slots are plain shapes: a dict
    # subclass answering a different count on the tail read, or a
    # generator spelling the slot range, is refused (see
    # test_holder_and_slots_must_be_exact_shapes).
    ops = chunked_array_teardown(
        {"slots": [None], "inner_count": (1 << 61) + 3})
    assert ops == [("free_chunk", 0x200), ("free_inner", 24)]


def test_inner_count_must_be_an_exact_int_not_a_subclass():
    # +0x08 is a qword: an int subclass overriding __and__ must not
    # invent the tail sized-delete length, as in the triplet sibling
    # model (0x5d5a200) and the buffer-inner model (0x5d58ed0).
    class LyingCount(int):
        def __and__(self, other):
            return 999

    for count in (LyingCount(3), True):
        try:
            chunked_array_teardown({"inner_count": count, "slots": []})
        except ValueError:
            continue
        raise AssertionError("non-exact inner_count accepted: %r" % (count,))


def test_holder_and_slots_must_be_exact_shapes():
    class Lying(dict):
        pass

    def gen():
        yield None

    for bad in (Lying(slots=[], inner_count=1), ["slots"], "holder",
                True, 0x1000, {}, {"inner_count": 1},
                {"slots": []}, {"slots": "ab", "inner_count": 1},
                {"slots": {"a": 1}, "inner_count": 1},
                {"slots": ("a",), "inner_count": 1},
                {"slots": gen(), "inner_count": 1}):
        try:
            chunked_array_teardown(bad)
        except ValueError:
            continue
        raise AssertionError("malformed holder accepted: %r" % (bad,))



def test_pinned_constants_refused_0315():
    # CHUNK_SIZE=0 freed every chunk at size 0 instead of
    # the routine's exact 0x200 sized delete; MASK64=255
    # read holder 0x100 as the null inner and freed
    # nothing, and wrapped the inner tail size at byte
    # width. Deleted, either crashed raw with NameError.
    import chunked_array_teardown_58fb0_115 as tool0315
    names = ('CHUNK_SIZE', 'MASK64')
    saved = {name: getattr(tool0315, name) for name in names}
    try:
        for field, bad in (('CHUNK_SIZE', 0), ('MASK64', 255)):
            setattr(tool0315, field, bad)
            try:
                chunked_array_teardown(
                    {"inner_count": 1, "slots": ["a"]})
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), field
            else:
                raise AssertionError('tampered %s accepted' % field)
            finally:
                setattr(tool0315, field, saved[field])
        del tool0315.CHUNK_SIZE
        try:
            chunked_array_teardown(None)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('deleted CHUNK_SIZE accepted')
    finally:
        for name, value in saved.items():
            setattr(tool0315, name, value)
    assert chunked_array_teardown(
        {"inner_count": 1, "slots": ["a"]}) == [
        ("free_chunk", 0x200), ("free_inner", 8)]
    assert chunked_array_teardown(None) == []
