"""Tests for the node #115 composite teardown model (0x5d51010).

Target-grounded expectations: the seven phases in order, the
SSO rule in both arrays, the backwards first walk and the
forwards second walk, the vacuous post-reset re-walk, the
buffer and pointer-vector delete sizes, the head-count
zeroing, the end reset preceding the pointer null check, and
the input guards. Run from the repository root:

    python3 tests/test_composite_teardown_51010_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from composite_teardown_51010_115 import (
    DELETE_CALLEE, DESTROY_CALLEE, ELEMENT_STRIDE,
    MEMBER_DELETE_SIZE, CompositeObject, StringField,
    teardown_composite)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def test_constants():
    check("destroy callee", DESTROY_CALLEE == 0x5D8D820)
    check("member delete size", MEMBER_DELETE_SIZE == 0x290)
    check("element stride", ELEMENT_STRIDE == 0x30)
    check("delete callee", DELETE_CALLEE == 0x63F0D80)


def test_empty_object():
    obj = CompositeObject()
    events = teardown_composite(obj)
    check("empty object only records the vacuous re-walk",
          events == [("rewalk_vacuous",)])
    check("empty head count stays zero", obj.head_count == 0)
    check("empty second end reset recorded", obj.second_end_reset is True)


def test_member_phase():
    obj = CompositeObject(member="m1")
    events = teardown_composite(obj)
    check("member destroy precedes its delete",
          events[:2] == [("destroy", "m1"), ("delete", "m1", 0x290)])
    check("member slot value untouched", obj.member == "m1")


def test_first_array_backwards():
    obj = CompositeObject(first=[
        StringField("a", 3), StringField("b", 0, inline=True),
        StringField("c", 7)])
    events = teardown_composite(obj)
    deletes = [e for e in events if e[0] == "delete"]
    check("first array walked backwards, inline skipped",
          deletes == [("delete", "c", 8), ("delete", "a", 4)])
    check("first count ends at zero", obj.first_count == 0)


def test_second_array_forwards_and_buffer():
    obj = CompositeObject(
        second=[StringField("x", 1), StringField("y", 2, inline=True),
                StringField("z", 0)],
        second_buffer_size=0x300)
    events = teardown_composite(obj)
    check("second array forwards with cap + 1, inline skipped",
          [e for e in events if e[0] == "delete"] ==
          [("delete", "x", 2), ("delete", "z", 1),
           ("delete", "second_buffer", 0x300)])
    check("second end reset recorded", obj.second_end_reset is True)


def test_rewalk_deletes_nothing_twice():
    obj = CompositeObject(second=[StringField("only", 5)])
    events = teardown_composite(obj)
    check("second string deleted exactly once despite the re-walk",
          events.count(("delete", "only", 6)) == 1)
    check("re-walk recorded vacuous",
          ("rewalk_vacuous",) in events)


def test_head_count_and_pointer_vector():
    obj = CompositeObject(head_count=9, ptr_begin="p",
                          ptr_end="q", ptr_cap_size=0x40)
    events = teardown_composite(obj)
    check("head count zeroed", obj.head_count == 0)
    check("pointer end reset before the tail delete",
          events == [("rewalk_vacuous",), ("zero", "head_count"),
                     ("reset", "ptr_end"), ("tail_delete", "p", 0x40)])
    check("pointer end now equals begin", obj.ptr_end == "p")


def test_pointer_null_begin_resets_end():
    obj = CompositeObject(ptr_begin=None, ptr_end="q")
    events = teardown_composite(obj)
    check("null begin still resets the end, no delete",
          events == [("rewalk_vacuous",), ("reset", "ptr_end")])
    check("pointer end reset to null", obj.ptr_end is None)


def test_full_order():
    obj = CompositeObject(
        member="m", first=[StringField("f1", 1)],
        second=[StringField("s1", 2)], second_buffer_size=0x90,
        head_count=1, ptr_begin="p", ptr_end="p",
        ptr_cap_size=0x18)
    events = teardown_composite(obj)
    check("full phase order",
          events == [("destroy", "m"), ("delete", "m", 0x290),
                     ("delete", "f1", 2), ("delete", "s1", 3),
                     ("rewalk_vacuous",),
                     ("delete", "second_buffer", 0x90),
                     ("zero", "head_count"),
                     ("tail_delete", "p", 0x18)])


def test_guards():
    try:
        teardown_composite(None)
        check("null object raises", False)
    except ValueError:
        check("null object raises", True)
    obj = CompositeObject(first=[StringField("a", 1)])
    obj.first_count = 3
    try:
        teardown_composite(obj)
        check("count mismatch raises", False)
    except ValueError:
        check("count mismatch raises", True)


def test_fields_read_at_qword_width():
    obj = CompositeObject(
        first=[StringField("a", (1 << 64) + 7)],
        second=[StringField("b", -1), StringField("c", True, inline=True)],
        second_buffer_size=(1 << 64) + 0x90,
        head_count=1 << 64,
        ptr_begin="p", ptr_end="p", ptr_cap_size=(1 << 64) + 0x40)
    events = teardown_composite(obj)
    check("wide capacity wraps", ("delete", "a", 8) in events)
    check("capacity -1 frees 0", ("delete", "b", 0) in events)
    check("second buffer size qword",
          ("delete", "second_buffer", 0x90) in events)
    check("head count reading zero is not zeroed",
          ("zero", "head_count") not in events)
    check("ptr cap size qword", ("tail_delete", "p", 0x40) in events)
    try:
        teardown_composite(CompositeObject(head_count=True))
    except ValueError:
        check("bool head count refused", True)
    else:
        check("bool head count refused", False)

def test_bool_second_capacity_refusal_is_side_effect_free():
    obj = CompositeObject(first=[StringField("a", 7)],
                          second=[StringField("b", True)])
    try:
        teardown_composite(obj)
    except ValueError:
        check("bool second capacity refused", True)
    else:
        check("bool second capacity refused", False)
    check("refusal leaves first_count", obj.first_count == 1)
    check("refusal leaves second_end_reset",
          obj.second_end_reset is False)
    obj.second[0].capacity = 3
    events = teardown_composite(obj)
    check("corrected retry completes",
          ("delete", "a", 8) in events
          and ("delete", "b", 4) in events)


def test_exact_shapes_refused_before_mutation():
    class EvilAnd(int):
        def __and__(self, other):
            return 0

    class SubStr(str):
        pass

    def refused(build, name):
        obj = build()
        before = (obj.first_count, obj.second_end_reset,
                  obj.head_count, obj.ptr_end)
        try:
            teardown_composite(obj)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
        check(name + " side-effect free",
              (obj.first_count, obj.second_end_reset,
               obj.head_count, obj.ptr_end) == before)

    # Int-subclass qwords mask to zero under isinstance checks.
    refused(lambda: CompositeObject(
        first=[StringField("a", EvilAnd(7))]), "evil capacity refused")
    refused(lambda: CompositeObject(head_count=EvilAnd(9)),
            "evil head count refused")
    refused(lambda: CompositeObject(second_buffer_size=EvilAnd(0x90)),
            "evil buffer size refused")
    refused(lambda: CompositeObject(ptr_begin="p", ptr_end="p",
                                    ptr_cap_size=EvilAnd(0x40)),
            "evil ptr cap size refused")
    # Identity slots take only None or an exact non-empty str.
    for junk in (42, True, "", SubStr("m")):
        refused(lambda junk=junk: CompositeObject(member=junk),
                "junk member %r refused" % (junk,))
        refused(lambda junk=junk: CompositeObject(
            first=[StringField(junk, 1)]),
            "junk heap pointer %r refused" % (junk,))
        refused(lambda junk=junk: CompositeObject(ptr_begin=junk),
                "junk ptr begin %r refused" % (junk,))
    # Container/element/inline shapes, incl. post-construction.
    for junk in ({"a": 1}, "ab", {"a"}, (x for x in [])):
        try:
            CompositeObject(first=junk)
        except ValueError:
            check("constructor alias %r refused" % type(junk), True)
        else:
            check("constructor alias %r refused" % type(junk), False)

    def mutated(**kw):
        obj = CompositeObject(first=[StringField("a", 1)],
                              head_count=5, ptr_begin="p",
                              ptr_end="q", ptr_cap_size=0x10)
        for key, value in kw.items():
            setattr(obj, key, value)
        return obj

    refused(lambda: mutated(first={"a": StringField("a", 1)}),
            "dict first refused")
    refused(lambda: mutated(second="ab"), "str second refused")
    refused(lambda: mutated(first=["a"]), "junk element refused")
    refused(lambda: mutated(
        first=[StringField("a", 1, inline=1)]), "inline=1 refused")
    refused(lambda: mutated(
        first=[StringField("a", 1, inline="no")]),
        "inline str refused")
    refused(lambda: mutated(first_count=True), "bool count refused")
    refused(lambda: mutated(first_count=1.0), "float count refused")
    # Unread slots stay unread: inline pointer/capacity and the
    # null-begin ptr_cap_size may hold anything.
    obj = CompositeObject(
        first=[StringField(42, "junk", inline=True)],
        ptr_begin=None, ptr_end="q", ptr_cap_size="junk")
    check("unread junk accepted",
          teardown_composite(obj) ==
          [("rewalk_vacuous",), ("reset", "ptr_end")])


def test_count_width_and_array_identity():
    # The qword test at 0x5d51055 skips the count store when zero.
    obj = CompositeObject()
    obj.first_count = 1 << 64
    check("zero low qword bypasses store",
          teardown_composite(obj) == [("rewalk_vacuous",)]
          and obj.first_count == 1 << 64)
    for high in (-1, 1):
        obj = CompositeObject(first=[StringField("x", 2)])
        obj.first_count = (high << 64) + 1
        check("low count one for high %d" % high,
              teardown_composite(obj) ==
              [("delete", "x", 3), ("rewalk_vacuous",)]
              and obj.first_count == 0)

    class LooksLikeList(type):
        def __eq__(cls, other):
            return other is list

    class Alias(list, metaclass=LooksLikeList):
        pass

    for field in ("first", "second"):
        for constructor in (True, False):
            name = "%s array alias at construction=%s" % (field, constructor)
            obj = CompositeObject(head_count=1)
            try:
                if constructor:
                    CompositeObject(**{field: Alias()})
                else:
                    setattr(obj, field, Alias())
                    teardown_composite(obj)
            except ValueError:
                check(name, obj.head_count == 1 and not obj.second_end_reset)
            else:
                check(name, False)


def test_deleted_fields_refused_before_mutation():
    def refused(build, name):
        obj = build()
        keys = ("first_count", "second_end_reset",
                "head_count", "ptr_end")
        before = tuple(obj.__dict__.get(key) for key in keys)
        try:
            teardown_composite(obj)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
        check(name + " side-effect free",
              tuple(obj.__dict__.get(key) for key in keys) == before)

    def build():
        return CompositeObject(
            first=[StringField("a", 1)], head_count=5,
            ptr_begin="p", ptr_end="q", ptr_cap_size=0x10)

    for field in ("member", "first", "first_count", "second",
                  "second_buffer_size", "head_count",
                  "ptr_begin", "ptr_end", "ptr_cap_size"):
        def make(field=field):
            obj = build()
            delattr(obj, field)
            return obj
        refused(make, "deleted %s refused" % field)
    for field in ("inline", "pointer", "capacity"):
        def make(field=field):
            element = StringField("a", 1)
            delattr(element, field)
            return CompositeObject(first=[element], head_count=5)
        refused(make, "deleted StringField %s refused" % field)
    element = StringField("a", 1, inline=True)
    del element.pointer
    del element.capacity
    obj = CompositeObject(first=[element], ptr_begin=None,
                          ptr_end="q")
    del obj.ptr_cap_size
    check("deleted unread slots stay unread",
          teardown_composite(obj) ==
          [("rewalk_vacuous",), ("reset", "ptr_end")])


def test_respelled_stored_field_keys_refused():
    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)

    def refused(build, name):
        obj = build()
        keys = ("first_count", "second_end_reset",
                "head_count", "ptr_end")
        before = tuple(obj.__dict__.get(key) for key in keys)
        try:
            teardown_composite(obj)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
        check(name + " side-effect free",
              tuple(obj.__dict__.get(key) for key in keys) == before)

    def build():
        return CompositeObject(
            first=[StringField("a", 1)], head_count=5,
            ptr_begin="p", ptr_end="q", ptr_cap_size=0x10)

    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones.
    for field in ("member", "first", "first_count", "second",
                  "second_buffer_size", "head_count",
                  "ptr_begin", "ptr_end", "ptr_cap_size"):
        def make(field=field):
            obj = build()
            respell(obj, field)
            return obj
        refused(make, "respelled %s refused" % field)
    for field in ("inline", "pointer", "capacity"):
        def make(field=field):
            element = StringField("a", 1)
            respell(element, field)
            return CompositeObject(first=[element], head_count=5)
        refused(make, "respelled StringField %s refused" % field)
    # Inline pointer/capacity and the null-begin ptr_cap_size
    # stay unread, respelled or not.
    element = StringField("a", 1, inline=True)
    respell(element, "pointer")
    respell(element, "capacity")
    obj = CompositeObject(first=[element], ptr_begin=None,
                          ptr_end="q")
    respell(obj, "ptr_cap_size")
    check("respelled unread slots stay unread",
          teardown_composite(obj) ==
          [("rewalk_vacuous",), ("reset", "ptr_end")])
    check("exact object still tears down",
          teardown_composite(build())[0] == ("delete", "a", 2))


def test_lone_surrogate_identities_refused():
    def refused(build, name):
        obj = build()
        keys = ("first_count", "second_end_reset",
                "head_count", "ptr_end")
        before = tuple(obj.__dict__.get(key) for key in keys)
        try:
            teardown_composite(obj)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
        check(name + " side-effect free",
              tuple(obj.__dict__.get(key) for key in keys) == before)

    # A lone surrogate is exact str but not UTF-8 encodable
    # evidence text: every read pointer identity refuses it
    # before any event or mutation.
    refused(lambda: CompositeObject(member="\ud800",
                                    head_count=5),
            "surrogate member refused")
    refused(lambda: CompositeObject(
                first=[StringField("\udfff", 1)], head_count=5),
            "surrogate first pointer refused")
    refused(lambda: CompositeObject(
                second=[StringField("x\ud800y", 1)], head_count=5),
            "surrogate second pointer refused")
    refused(lambda: CompositeObject(ptr_begin="\ud800",
                                    ptr_end="q", ptr_cap_size=0x10,
                                    head_count=5),
            "surrogate ptr_begin refused")
    refused(lambda: CompositeObject(ptr_end="\udfff",
                                    head_count=5),
            "surrogate ptr_end refused")
    # An inline element's pointer slot is never read, so a
    # surrogate there stays unread, as in the binary.
    obj = CompositeObject(
        first=[StringField("\ud800", 1, inline=True)])
    check("surrogate inline pointer stays unread",
          teardown_composite(obj) == [("rewalk_vacuous",)])
    check("exact identity still tears down",
          teardown_composite(CompositeObject(member="m"))[0]
          == ("destroy", "m"))


def main():
    test_constants()
    test_empty_object()
    test_member_phase()
    test_first_array_backwards()
    test_second_array_forwards_and_buffer()
    test_rewalk_deletes_nothing_twice()
    test_head_count_and_pointer_vector()
    test_pointer_null_begin_resets_end()
    test_full_order()
    test_guards()
    test_fields_read_at_qword_width()
    test_bool_second_capacity_refusal_is_side_effect_free()
    test_exact_shapes_refused_before_mutation()
    test_count_width_and_array_identity()
    test_deleted_fields_refused_before_mutation()
    test_respelled_stored_field_keys_refused()
    test_lone_surrogate_identities_refused()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
