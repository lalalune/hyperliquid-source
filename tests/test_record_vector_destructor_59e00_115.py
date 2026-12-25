#!/usr/bin/env python3
"""Tests for the node #115 record-vector destructor model."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from record_vector_destructor_59e00_115 import (  # noqa: E402
    SENTINEL, destroy_record, destroy_vector, empty_record, release,
    shared_vector, string_vector)


def test_null_outer_begin_frees_nothing():
    assert destroy_vector([empty_record()], None) == []


def test_empty_range_still_frees_outer_buffer():
    assert destroy_vector([], 0x600) == [("free_outer_buffer", 0x600)]


def test_empty_record_only_frees_outer_buffer():
    assert destroy_vector([empty_record()], 0x300) == [
        ("free_outer_buffer", 0x300)]


def test_release_outcomes():
    assert release(None) == "skip"
    assert release(SENTINEL) == "destroy"
    assert release(1) == "destroy"
    assert release(2) == "decrement"
    assert release(0x100000002) == "decrement"


def test_last_use_count_is_low_dword():
    # After the qword sentinel compare the count is decremented as a
    # dword and tested with `cmp $0x1,%eax` (0x5d59e6e, 0x5d59fbb,
    # helper 0x5d350ec): use count 1 destroys for any weak count.
    for weak in (0, 2, 3, 0xFFFFFFFF):
        assert release((weak << 32) | 1) == "destroy"
        assert release((weak << 32) | 2) == "decrement"
    assert release((1 << 64) + 0x200000001) == "destroy"
    # A count is not a pointer: a non-null control block whose count
    # reads zero is still decremented, never skipped.
    for zero in (0, 1 << 64, 1 << 32):
        assert release(zero) == "decrement"
    assert shared_vector([0x200000001, None, 0x200000002], None) == [
        ("release", "destroy"), ("release", "decrement")]
    rec = empty_record()
    rec["inlined"] = {"0x2f8": 0x200000001}
    rec["helpers"] = {"0x2c0": 0x300000001}
    rec["last"] = 0x200000001
    assert destroy_record(rec) == [
        ("release", "0x2f8", "destroy"),
        ("release", "0x2c0", "destroy"),
        ("release", "0x58", "destroy")]


def test_string_short_form_rule():
    ops = string_vector(
        [{"inline": True, "capacity": 15},
         {"inline": False, "capacity": 15},
         {"inline": False, "capacity": 0}], 0x50)
    assert ops == [("free_string", 16), ("free_string", 1),
                   ("free_buffer", 0x50)]


def test_shared_vector_skips_null_elements():
    ops = shared_vector([None, 5, 1, SENTINEL], 0x20)
    assert ops == [("release", "decrement"), ("release", "destroy"),
                   ("release", "destroy"), ("free_buffer", 0x20)]


def test_full_record_phase_order():
    rec = empty_record()
    rec["inlined"] = {"0x2f8": 3, "0x2e8": SENTINEL, "0x298": 1}
    rec["strings"] = ([{"inline": False, "capacity": 7}], 0x28)
    rec["helpers"] = {"0x2c0": 9, "0x210": None, "0x1f8": 1,
                      "0x1d8": SENTINEL, "0x130": 4}
    rec["shared"] = ([None, 2], 0x10)
    rec["plain"] = {"0xb0": 0x40, "0x70": None}
    rec["last"] = 1
    assert destroy_record(rec) == [
        ("release", "0x2f8", "decrement"),
        ("release", "0x2e8", "destroy"),
        ("free_string", 8), ("free_buffer", 0x28),
        ("release", "0x2c0", "decrement"),
        ("release", "0x298", "destroy"),
        ("release", "0x1f8", "destroy"),
        ("release", "0x1d8", "destroy"),
        ("release", "decrement"), ("free_buffer", 0x10),
        ("release", "0x130", "decrement"),
        ("free_buffer", "0xb0", 0x40),
        ("release", "0x58", "destroy"),
    ]


def test_holder_itself_never_freed():
    ops = destroy_vector([empty_record()], 0x300)
    assert all(op[0] != "free_holder" for op in ops)
    assert ops == [("free_outer_buffer", 0x300)]


def test_fields_read_at_qword_width():
    assert release((1 << 64) + SENTINEL) == "destroy"
    assert release((1 << 64) + 1) == "destroy"
    assert release((1 << 64) + 2) == "decrement"
    ops = string_vector(
        [{"inline": False, "capacity": (1 << 64) + 7},
         {"inline": False, "capacity": -1},
         {"inline": True, "capacity": True}], (1 << 64) + 0x50)
    assert ops == [("free_string", 8), ("free_string", 0),
                   ("free_buffer", 0x50)]
    rec = empty_record()
    rec["plain"] = {"0xb0": (1 << 64) + 0x40}
    assert destroy_record(rec) == [("free_buffer", "0xb0", 0x40)]
    assert destroy_vector([], (1 << 64) + 0x600) == [
        ("free_outer_buffer", 0x600)]
    assert destroy_vector([empty_record()], None) == []
    try:
        release(True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool count accepted")

def test_none_outer_skips_record_walk_and_bool_outer_refused_first():
    # Null begin returns plainly: records are never walked, so even a
    # malformed record is left unread.
    assert destroy_vector([{"malformed": True}], None) == []
    # A malformed (bool) outer size is refused before the record walk.
    try:
        destroy_vector([{"malformed": True}], True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool outer_buffer_size not refused")


def test_exact_shapes_refused():
    class I(int):
        pass

    def refused(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("malformed shape accepted")

    refused(lambda: release(I(1)))
    refused(lambda: string_vector(
        [{"inline": "false", "capacity": 7}], None))
    refused(lambda: string_vector([{"inline": False}], None))
    rec = empty_record()
    rec["inlined"] = {"0x2f9": 1}
    refused(lambda: destroy_record(rec))
    refused(lambda: destroy_record({**empty_record(), "bogus": 1}))
    refused(lambda: destroy_vector((empty_record(),), 0x300))
    assert destroy_vector([{"malformed": True}], None) == []
    assert string_vector([{"inline": True, "capacity": True}], None) == []


def test_aliased_record_and_heap_element_refused():
    # One record dict is one 0x300-byte slot: filing it twice
    # would run every phase and free twice.
    rec = empty_record()
    rec["strings"] = ([{"inline": False, "capacity": 7}], 0x28)
    for fn in (lambda: destroy_vector([rec, rec], 0x600),
               lambda: string_vector(
                   [rec["strings"][0][0], rec["strings"][0][0]], None)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("aliased slot accepted")
    # The same heap element across two distinct records is the
    # same double free.
    other = empty_record()
    other["strings"] = (rec["strings"][0], 0x28)
    try:
        destroy_vector([rec, other], 0x600)
    except ValueError:
        pass
    else:
        raise AssertionError("cross-record heap alias accepted")
    # Distinct equal records/elements still free twice, and a
    # shared inline element (no allocation) stays a no-op.
    twin = empty_record()
    twin["strings"] = ([{"inline": False, "capacity": 7}], 0x28)
    assert destroy_vector([rec, twin], 0x600) == [
        ("free_string", 8), ("free_buffer", 0x28),
        ("free_string", 8), ("free_buffer", 0x28),
        ("free_outer_buffer", 0x600)]
    inline_el = {"inline": True, "capacity": 15}
    assert string_vector([inline_el, inline_el], None) == []


def test_respelled_field_keys_refuse_and_null_outer_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    def refused(fn, what):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(what)
    for name in ("inlined", "strings", "helpers", "shared",
                 "plain", "last"):
        rec = respell(empty_record(), name)
        refused(lambda rec=rec: destroy_record(rec),
                "respelled %s accepted" % name)
        # A null outer begin never walks the record.
        assert destroy_vector([rec], None) == []
    for member, field, value in (("inlined", "0x2f8", 1),
                                 ("helpers", "0x2c0", 1),
                                 ("plain", "0xb0", 0x40)):
        rec = empty_record()
        rec[member] = respell({field: value}, field)
        refused(lambda rec=rec: destroy_record(rec),
                "respelled %s field accepted" % member)
    for name in ("inline", "capacity"):
        el = respell({"inline": False, "capacity": 7}, name)
        refused(lambda el=el: string_vector([el], None),
                "respelled string %s accepted" % name)
