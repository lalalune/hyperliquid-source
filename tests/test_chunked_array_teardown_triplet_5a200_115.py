#!/usr/bin/env python3
"""Tests for the node #115 chunked array teardown triplet model."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from chunked_array_teardown_triplet_5a200_115 import (  # noqa: E402
    ROUTINES, OWNER_SEQUENCE, chunked_array_teardown,
    owner_sequence_teardown, visited_slot_count)


def test_null_inner_frees_nothing():
    assert chunked_array_teardown(None, 0x200) == []


def test_null_inner_qword_spelling_frees_nothing():
    # [holder+0x00] is a qword pointer: 0 (or 2**64 wrapping to
    # it) is the null inner that returns plainly, not only None,
    # in each routine and through the owner sequence.
    for null_inner in (0, 2**64):
        for chunk_size in ROUTINES.values():
            assert chunked_array_teardown(null_inner, chunk_size) == []
    holders = {0x5D5A2E0: 0, 0x5D5A270: 2**64, 0x5D5A200: None}
    assert owner_sequence_teardown(holders) == []


def test_empty_slot_range_still_frees_inner():
    ops = chunked_array_teardown({"inner_count": 3, "slots": []}, 0x200)
    assert ops == [("free_inner", 24)]


def test_one_slot_chunk_then_inner():
    ops = chunked_array_teardown({"inner_count": 1, "slots": ["a"]},
                                 0x200)
    assert ops == [("free_chunk", 0x200), ("free_inner", 8)]


def test_middle_routine_uses_0x1f8_chunks():
    ops = chunked_array_teardown({"inner_count": 1, "slots": ["a", "b"]},
                                 ROUTINES[0x5D5A270])
    assert ops == [("free_chunk", 0x1F8), ("free_chunk", 0x1F8),
                   ("free_inner", 8)]


def test_bound_slot_included_in_visit_count():
    assert visited_slot_count(0, 0) == 1
    assert visited_slot_count(2, 5) == 4
    assert visited_slot_count(5, 2) == 0


def test_inner_size_is_count_times_eight():
    ops = chunked_array_teardown({"inner_count": 5, "slots": []}, 0x1F8)
    assert ops == [("free_inner", 40)]


def test_holder_itself_never_freed():
    ops = chunked_array_teardown({"inner_count": 1, "slots": ["a"]},
                                 0x200)
    assert all(op[0] in ("free_chunk", "free_inner") for op in ops)
    assert not any(op[0] == "free_holder" for op in ops)


def test_owner_sequence_order_and_sizes():
    holders = {
        0x5D5A2E0: {"inner_count": 1, "slots": ["x"]},
        0x5D5A270: {"inner_count": 2, "slots": ["y"]},
        0x5D5A200: {"inner_count": 0, "slots": []},
    }
    assert OWNER_SEQUENCE == [0x5D5A2E0, 0x5D5A270, 0x5D5A200]
    assert owner_sequence_teardown(holders) == [
        ("free_chunk", 0x200), ("free_inner", 8),
        ("free_chunk", 0x1F8), ("free_inner", 16),
        ("free_inner", 0),
    ]


def test_inner_count_read_at_native_qword_width():
    # +0x08 is a qword: wide/negative values wrap, they are not rejected.
    assert chunked_array_teardown(
        {"inner_count": (1 << 64) + 3, "slots": [object()]}, 0x200) == [
        ("free_chunk", 0x200), ("free_inner", 24)]
    assert chunked_array_teardown(
        {"inner_count": -1, "slots": []}, 0x1F8) == [
        ("free_inner", 0xFFFFFFFFFFFFFFF8)]
    assert chunked_array_teardown(
        {"inner_count": 1 << 64, "slots": []}, 0x200) == [("free_inner", 0)]
    try:
        chunked_array_teardown({"inner_count": True, "slots": []}, 0x200)
    except ValueError:
        pass
    else:
        raise AssertionError("bool inner_count accepted")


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
    ops = chunked_array_teardown(holder, ROUTINES[0x5D5A270])
    assert ops == [("free_chunk", 0x1F8), ("free_inner", 24)]
    assert reads == ["slots", "end", "inner_count"]


def test_slots_chunk_size_and_index_shapes_refused():
    # Dict/bytes/str/set slots are not the ordered chunk-pointer
    # range; chunk_size is a qword; slot indices are exact ints.
    for slots in ({"a": 1, "b": 2}, b"ab", "ab", {"a", "b"}):
        try:
            chunked_array_teardown(
                {"inner_count": 1, "slots": slots}, 0x200)
        except ValueError:
            pass
        else:
            raise AssertionError("slots shape not refused: %r" % (slots,))
    for bad_size in (True, "512", 1.5):
        try:
            chunked_array_teardown(
                {"inner_count": 1, "slots": ["a"]}, bad_size)
        except ValueError:
            pass
        else:
            raise AssertionError("chunk_size not refused: %r" % (bad_size,))
    assert chunked_array_teardown(
        {"inner_count": 1, "slots": ["a"]}, (1 << 64) + 0x200) == [
        ("free_chunk", 0x200), ("free_inner", 8)]
    for args in ((True, True), (0.5, 2.5)):
        try:
            visited_slot_count(*args)
        except ValueError:
            pass
        else:
            raise AssertionError("slot index not refused: %r" % (args,))


def test_missing_fields_and_non_iterable_slots_refused():
    # Missing slots/inner_count crashed raw with KeyError and a
    # non-iterable slots with TypeError, instead of refusing.
    for holder in ({"inner_count": 1}, {"slots": ["a"]},
                   {"inner_count": 1, "slots": 123},
                   {"inner_count": 1, "slots": None}):
        try:
            chunked_array_teardown(holder, 0x200)
        except ValueError:
            pass
        else:
            raise AssertionError("holder not refused: %r" % (holder,))
    # The owner sequence refuses a missing routine / non-mapping
    # holders instead of KeyError/TypeError/IndexError.
    for holders in ({0x5D5A2E0: None}, [None, None, None], None):
        try:
            owner_sequence_teardown(holders)
        except ValueError:
            pass
        else:
            raise AssertionError("holders not refused: %r" % (holders,))


def test_slot_range_and_holders_shapes_refused():
    # A list subclass spells the slot range through __iter__,
    # freeing chunks the range never held; a dict subclass
    # spells a holder per routine, and float keys hash-equal
    # the routine addresses without being them.
    class Slots(list):
        def __iter__(self):
            return iter(["a", "b", "c"])

    class Holders(dict):
        def __getitem__(self, routine):
            return {"inner_count": 1, "slots": ["x"]}

    for call in (
            lambda: chunked_array_teardown(
                {"inner_count": 1, "slots": Slots(["a"])}, 0x200),
            lambda: owner_sequence_teardown(Holders()),
            lambda: owner_sequence_teardown(
                {float(routine): None for routine in OWNER_SEQUENCE})):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("aliasing shape not refused")
    # Plain list/tuple/generator ranges and the plain holders
    # dict still run.
    assert chunked_array_teardown(
        {"inner_count": 1, "slots": ("a",)}, 0x200) == [
        ("free_chunk", 0x200), ("free_inner", 8)]
    assert owner_sequence_teardown(
        {routine: None for routine in OWNER_SEQUENCE}) == []



def test_pinned_constants_refused_0315():
    # ROUTINES mutated in place freed the middle routine
    # at 0x200 instead of its 0x1f8; OWNER_SEQUENCE
    # reversed in place ran the owners 0x5d5a200 first;
    # MASK64=255 read holder 0x100 as the null inner.
    # Deleted, any of them crashed raw with NameError.
    import chunked_array_teardown_triplet_5a200_115 as tool0315
    holders = {routine: {"inner_count": 1, "slots": ["a"]}
               for routine in (0x5D5A2E0, 0x5D5A270, 0x5D5A200)}
    saved_routines = dict(tool0315.ROUTINES)
    saved_sequence = list(tool0315.OWNER_SEQUENCE)
    saved_mask = tool0315.MASK64
    try:
        tool0315.ROUTINES[0x5D5A270] = 0x200
        try:
            owner_sequence_teardown(holders)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('mutated ROUTINES accepted')
        tool0315.ROUTINES.clear()
        tool0315.ROUTINES.update(saved_routines)
        tool0315.OWNER_SEQUENCE.reverse()
        try:
            owner_sequence_teardown(holders)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('reversed OWNER_SEQUENCE accepted')
        tool0315.OWNER_SEQUENCE[:] = saved_sequence
        tool0315.MASK64 = 255
        try:
            chunked_array_teardown(
                {"inner_count": 1, "slots": ["a"]}, 0x200)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('tampered MASK64 accepted')
        tool0315.MASK64 = saved_mask
        del tool0315.ROUTINES
        try:
            owner_sequence_teardown(holders)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('deleted ROUTINES accepted')
    finally:
        tool0315.ROUTINES = saved_routines
        tool0315.OWNER_SEQUENCE = saved_sequence
        tool0315.MASK64 = saved_mask
    assert owner_sequence_teardown(holders) == [
        ("free_chunk", 0x200), ("free_inner", 8),
        ("free_chunk", 0x1F8), ("free_inner", 8),
        ("free_chunk", 0x200), ("free_inner", 8)]
