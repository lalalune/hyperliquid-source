"""Tests for the node #115 destructor chain model (0x5d519d0).

Target-grounded expectations: the destructor call first, the
index-ordered pointer-vector walk with its index-8 chunk
switch, destroy-then-delete pairs with size 0xd20, null
skips, the post-loop zeroing, end reset and buffer delete
in order, the teardown tail jump last, and the input
guards. Run from the repository root:

    python3 tests/test_destructor_chain_519d0_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from destructor_chain_519d0_115 import (
    DELETE_CALLEE, DESTROY_CALLEE, DESTRUCTOR_CALLEE,
    ELEMENT_DELETE_SIZE, FIRST_CHUNK_LIMIT, TEARDOWN_CALLEE,
    CompositeObject, destroy_chain)
import destructor_chain_519d0_115 as _mod0645

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def test_constants():
    check("destructor callee", DESTRUCTOR_CALLEE == 0x5D50DE0)
    check("destroy callee", DESTROY_CALLEE == 0x5F10D40)
    check("element delete size", ELEMENT_DELETE_SIZE == 0xD20)
    check("teardown callee", TEARDOWN_CALLEE == 0x5D51010)
    check("delete callee", DELETE_CALLEE == 0x63F0D80)
    check("first chunk limit", FIRST_CHUNK_LIMIT == 8)


def test_empty_object():
    obj = CompositeObject()
    events = destroy_chain(obj)
    check("empty object is destructor call then tail only",
          events == [("destructor_call",), ("tail",)])


def test_destructor_first_and_tail_last():
    obj = CompositeObject(first_chunk=["a"], first_count=1,
                          second_begin="buf", second_end="buf",
                          second_cap_size=0x40)
    events = destroy_chain(obj)
    check("destructor call first, tail last",
          events[0] == ("destructor_call",)
          and events[-1] == ("tail",))
    check("element destroy precedes its delete",
          events[1:3] == [("destroy", "a"), ("delete", "a", 0xD20)])
    check("first count zeroed", obj.first_count == 0)
    check("buffer deleted with cap size",
          ("delete", "second_buffer", 0x40) in events)


def test_chunk_switch_at_index_eight():
    obj = CompositeObject(
        first_chunk=["f%d" % i for i in range(8)], first_count=8,
        second_chunk=["s0", "s1"], second_begin="buf",
        second_end="end", second_cap_size=0x80)
    events = destroy_chain(obj)
    deletes = [e for e in events if e[0] == "delete"
               and e[1] != "second_buffer"]
    check("first chunk then second chunk, in index order",
          [e[1] for e in events if e[0] == "destroy"] ==
          ["f%d" % i for i in range(8)] + ["s0", "s1"])
    check("every element deleted with size 0xd20",
          all(size == 0xD20 for _tag, _ident, size in deletes))
    check("end reset precedes the buffer delete",
          events.index(("reset", "second_end"))
          < events.index(("delete", "second_buffer", 0x80)))


def test_null_elements_skipped():
    obj = CompositeObject(first_chunk=["a", None, "c"], first_count=3)
    events = destroy_chain(obj)
    check("null element skipped, others kept in order",
          events == [("destructor_call",),
                     ("destroy", "a"), ("delete", "a", 0xD20),
                     ("destroy", "c"), ("delete", "c", 0xD20),
                     ("zero", "first_count"), ("tail",)])


def test_index_rule_is_literal():
    # total = 0 + 2 = 2, so indices 0 and 1 both read the
    # first chunk; the second chunk is never visited on
    # this entry path, exactly as the binary's index rule
    # (not its counts) decides.
    obj = CompositeObject(first_chunk=["a", "b"], first_count=0,
                          second_chunk=["s0", "s1"])
    events = destroy_chain(obj)
    check("low first count leaves the second chunk unvisited",
          [e[1] for e in events if e[0] == "destroy"] == ["a", "b"])


def test_zero_count_path_skips_loop():
    obj = CompositeObject(second_begin="buf", second_end="buf",
                          second_cap_size=0x10)
    events = destroy_chain(obj)
    check("zero total skips the loop but still deletes the buffer",
          events == [("destructor_call",),
                     ("delete", "second_buffer", 0x10), ("tail",)])


def test_null_begin_deletes_nothing():
    obj = CompositeObject(first_chunk=["a"], first_count=1)
    events = destroy_chain(obj)
    check("null begin means no buffer delete",
          events == [("destructor_call",),
                     ("destroy", "a"), ("delete", "a", 0xD20),
                     ("zero", "first_count"), ("tail",)])
    check("null begin with null end needs no reset",
          ("reset", "second_end") not in events)


def test_end_reset_with_null_begin():
    obj = CompositeObject(second_begin=None, second_end="q")
    events = destroy_chain(obj)
    check("null begin with non-null end resets the end, no delete",
          events == [("destructor_call",), ("reset", "second_end"),
                     ("tail",)])
    check("second end reset to null", obj.second_end is None)


def test_full_order():
    obj = CompositeObject(
        first_chunk=["f0", "f1"], first_count=2,
        second_chunk=[], second_begin="buf", second_end="other",
        second_cap_size=0x30)
    events = destroy_chain(obj)
    check("full phase order",
          events == [("destructor_call",),
                     ("destroy", "f0"), ("delete", "f0", 0xD20),
                     ("destroy", "f1"), ("delete", "f1", 0xD20),
                     ("zero", "first_count"),
                     ("reset", "second_end"),
                     ("delete", "second_buffer", 0x30),
                     ("tail",)])


def test_guards():
    try:
        destroy_chain(None)
        check("null object raises", False)
    except ValueError:
        check("null object raises", True)
    obj = CompositeObject(first_chunk=["a"], first_count=-1)
    try:
        destroy_chain(obj)
        check("negative first count raises", False)
    except ValueError:
        check("negative first count raises", True)
    obj = CompositeObject(
        first_chunk=["f%d" % i for i in range(8)], first_count=9)
    try:
        destroy_chain(obj)
        check("second-chunk walk past the chunk raises", False)
    except ValueError:
        check("second-chunk walk past the chunk raises", True)
    obj = CompositeObject(first_chunk=["a"], first_count=9,
                          second_chunk=["s0"])
    try:
        destroy_chain(obj)
        check("first-chunk overrun raises", False)
    except ValueError:
        check("first-chunk overrun raises", True)


def test_fields_read_at_qword_width():
    # first_count is a qword: 2**64 reads as zero, so no walk and
    # no zeroing event; second_cap_size wraps likewise.
    obj = CompositeObject(first_chunk=["a"], first_count=1 << 64,
                          second_begin="buf", second_end="buf",
                          second_cap_size=(1 << 64) + 0x40)
    events = destroy_chain(obj)
    check("wide first_count reads zero",
          events == [("destructor_call",),
                     ("delete", "second_buffer", 0x40), ("tail",)])
    try:
        destroy_chain(CompositeObject(first_count=True))
    except ValueError:
        check("bool first_count refused", True)
    else:
        check("bool first_count refused", False)

def test_wide_zero_first_count_ends_stored_zero():
    # A wide-zero spelling reads as the zero qword (no walk, no
    # zeroing event), but teardown must still leave the stored
    # +0x218 field at 0, not at the wide spelling.
    for wide_zero in (1 << 64, -(1 << 64), 3 << 64):
        obj = CompositeObject(first_chunk=["a"], first_count=wide_zero)
        events = destroy_chain(obj)
        check("wide-zero %d emits no zeroing event" % wide_zero,
              events == [("destructor_call",), ("tail",)])
        check("wide-zero %d ends stored zero" % wide_zero,
              obj.first_count == 0)
    # A refused wide-zero teardown stays side-effect free.
    obj = CompositeObject(first_count=1 << 64, second_begin="buf",
                          second_end="buf", second_cap_size=True)
    try:
        destroy_chain(obj)
    except ValueError:
        check("refused wide-zero teardown refused", True)
    else:
        check("refused wide-zero teardown refused", False)
    check("refusal leaves wide-zero spelling untouched",
          obj.first_count == 1 << 64)


def test_bool_second_cap_size_refusal_is_side_effect_free():
    obj = CompositeObject(first_count=1, first_chunk=["a"],
                          second_begin="buf", second_end="other",
                          second_cap_size=True)
    try:
        destroy_chain(obj)
    except ValueError:
        check("bool second_cap_size refused", True)
    else:
        check("bool second_cap_size refused", False)
    check("refusal leaves first_count", obj.first_count == 1)
    check("refusal leaves second_end", obj.second_end == "other")
    obj.second_cap_size = 0x40
    events = destroy_chain(obj)
    check("corrected retry completes",
          ("zero", "first_count") in events
          and ("delete", "second_buffer", 0x40) in events)


def test_qword_sum_wraps_before_entry_test():
    # 0x5d51a05 adds at qword width and immediately branches on zero.
    obj = CompositeObject(first_count=(1 << 64) - 1, second_chunk=["unread"],
                          second_begin="a", second_end="b", second_cap_size=8)
    assert destroy_chain(obj) == [
        ("destructor_call",), ("zero", "first_count"), ("reset", "second_end"),
        ("delete", "second_buffer", 8), ("tail",)]


def test_exact_shapes_and_validate_before_mutate():
    class SubInt(int):
        pass

    class SubStr(str):
        pass

    def refused(name, build):
        try:
            destroy_chain(build())
        except ValueError:
            check(name, True)
        else:
            check(name, False)

    # Container aliases are refused at construction.
    for bad in ({"a": 1}, "ab", {"a", "b"}, (x for x in ["a"])):
        try:
            CompositeObject(first_chunk=bad, first_count=1)
        except ValueError:
            check("aliased first_chunk refused: %r" % type(bad), True)
        else:
            check("aliased first_chunk refused: %r" % type(bad), False)
    # Exact ints only: subclasses corrupt the qword masks.
    refused("int-subclass first_count refused",
            lambda: CompositeObject(first_chunk=["a"],
                                    first_count=SubInt(1)))
    refused("int-subclass second_cap_size refused",
            lambda: CompositeObject(second_begin="buf", second_end="buf",
                                    second_cap_size=SubInt(8)))
    # Junk element/buffer identities are refused when read.
    for junk in (42, "", True, SubStr("a")):
        refused("junk element refused: %r" % (junk,),
                lambda junk=junk: CompositeObject(first_chunk=[junk],
                                                  first_count=1))
    refused("junk second_begin refused",
            lambda: CompositeObject(second_begin=42, second_end=42,
                                    second_cap_size=8))
    refused("junk second_end refused",
            lambda: CompositeObject(second_begin=None, second_end=""))
    # Post-construction mutation is re-read exactly, and the
    # refusal leaves the object untouched.
    obj = CompositeObject(first_chunk=["a"], first_count=1,
                          second_begin="buf", second_end="other",
                          second_cap_size=8)
    obj.first_chunk = "ab"
    try:
        destroy_chain(obj)
    except ValueError:
        check("mutated string first_chunk refused", True)
    else:
        check("mutated string first_chunk refused", False)
    check("refusal leaves first_count", obj.first_count == 1)
    check("refusal leaves second_end", obj.second_end == "other")
    obj.first_chunk = ["a"]
    obj.second_chunk = {"s": 1}
    refused("mutated dict second_chunk refused", lambda: obj)
    check("second refusal leaves first_count", obj.first_count == 1)
    # Slots the walk never reads stay unread, as does
    # second_cap_size under a null begin pointer.
    obj = CompositeObject(first_chunk=["a", 42], first_count=1,
                          second_cap_size=True)
    check("unread first slot and cap size stay unread",
          destroy_chain(obj) == [("destructor_call",),
                                 ("destroy", "a"),
                                 ("delete", "a", 0xD20),
                                 ("zero", "first_count"), ("tail",)])
    obj = CompositeObject(first_chunk=["a", "b"], first_count=0,
                          second_chunk=[42, 43])
    check("unvisited second slots stay unread",
          [e[1] for e in destroy_chain(obj) if e[0] == "destroy"]
          == ["a", "b"])
    obj = CompositeObject(first_count=0, second_cap_size=True)
    obj.first_chunk = "junk"
    check("first_chunk unread under a zero total",
          destroy_chain(obj) == [("destructor_call",), ("tail",)])


def test_deleted_fields_refused_before_mutation():
    def refused(build, name):
        obj = build()
        keys = ("first_count", "second_end")
        before = tuple(obj.__dict__.get(key) for key in keys)
        try:
            destroy_chain(obj)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
        check(name + " side-effect free",
              tuple(obj.__dict__.get(key) for key in keys) == before)

    def build():
        return CompositeObject(
            first_chunk=["a"], first_count=1,
            second_begin="buf", second_end="buf",
            second_cap_size=0x40)

    for field in ("first_chunk", "first_count", "second_chunk",
                  "second_begin", "second_end", "second_cap_size"):
        def make(field=field):
            obj = build()
            delattr(obj, field)
            return obj
        refused(make, "deleted %s refused" % field)
    obj = CompositeObject(first_count=0)
    del obj.first_chunk
    del obj.second_cap_size
    check("deleted unread slots stay unread",
          destroy_chain(obj) == [("destructor_call",), ("tail",)])


def test_respelled_stored_field_keys_refused():
    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)
    # Always-read fields refuse a respelled stored key.
    for field in ("first_count", "second_chunk", "second_begin",
                  "second_end"):
        obj = CompositeObject()
        respell(obj, field)
        try:
            destroy_chain(obj)
        except ValueError:
            check("respelled %s refused" % field, True)
        else:
            check("respelled %s refused" % field, False)
    # first_chunk under a zero total and second_cap_size under a
    # null begin pointer stay unread, respelled or not.
    obj = CompositeObject()
    respell(obj, "first_chunk")
    respell(obj, "second_cap_size")
    check("respelled unread fields stay unread",
          destroy_chain(obj) == [("destructor_call",), ("tail",)])
    check("exact object still destroys",
          destroy_chain(CompositeObject())
          == [("destructor_call",), ("tail",)])


def test_pinned_constants_refused_0645():
    # FIRST_CHUNK_LIMIT rebound moved the index-8
    # chunk switch (skipping first-chunk elements or
    # walking the second chunk early), a narrowed
    # MASK64 wrapped the +0x218 count so elements
    # were never destroyed, ELEMENT_DELETE_SIZE
    # rebound sized each element delete another way,
    # and the callee constants rebound spelled other
    # routines than the pinned chain. A refused
    # chain emits no events and mutates nothing.
    names = ('DESTRUCTOR_CALLEE', 'DESTROY_CALLEE',
             'ELEMENT_DELETE_SIZE', 'TEARDOWN_CALLEE',
             'DELETE_CALLEE', 'FIRST_CHUNK_LIMIT', 'MASK64')
    saved = {name: getattr(_mod0645, name) for name in names}
    try:
        for field in names:
            obj = CompositeObject(first_chunk=["a"], first_count=1,
                                  second_begin="buf",
                                  second_end="other",
                                  second_cap_size=0x40)
            setattr(_mod0645, field, object())
            try:
                destroy_chain(obj)
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
                check("tampered %s refused" % field, True)
            else:
                check("tampered %s refused" % field, False)
            finally:
                setattr(_mod0645, field, saved[field])
            check("tampered %s side-effect free" % field,
                  obj.first_count == 1
                  and obj.second_end == "other")
        del _mod0645.FIRST_CHUNK_LIMIT
        try:
            destroy_chain(CompositeObject())
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
            check("deleted FIRST_CHUNK_LIMIT refused", True)
        else:
            check("deleted FIRST_CHUNK_LIMIT refused", False)
        finally:
            _mod0645.FIRST_CHUNK_LIMIT = saved['FIRST_CHUNK_LIMIT']
    finally:
        for name, value in saved.items():
            setattr(_mod0645, name, value)
    obj = CompositeObject(
        first_chunk=["f%d" % i for i in range(8)], first_count=8,
        second_chunk=["s0"], second_begin="buf", second_end="buf",
        second_cap_size=0x40)
    events = destroy_chain(obj)
    check("intact constants keep index-8 switch",
          events[0] == ("destructor_call",)
          and ("destroy", "f7") in events
          and ("delete", "s0", 0xD20) in events
          and events[-2:] == [("delete", "second_buffer", 0x40),
                              ("tail",)]
          and obj.first_count == 0)


def main():
    test_constants()
    test_empty_object()
    test_destructor_first_and_tail_last()
    test_chunk_switch_at_index_eight()
    test_null_elements_skipped()
    test_index_rule_is_literal()
    test_zero_count_path_skips_loop()
    test_null_begin_deletes_nothing()
    test_end_reset_with_null_begin()
    test_full_order()
    test_guards()
    test_fields_read_at_qword_width()
    test_wide_zero_first_count_ends_stored_zero()
    test_bool_second_cap_size_refusal_is_side_effect_free()
    test_qword_sum_wraps_before_entry_test()
    test_exact_shapes_and_validate_before_mutate()
    test_deleted_fields_refused_before_mutation()
    test_respelled_stored_field_keys_refused()
    test_pinned_constants_refused_0645()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
