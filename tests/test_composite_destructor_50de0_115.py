"""Tests for the node #115 composite destructor model
(tools/composite_destructor_50de0_115.py, RE-001 work item
RE-001-composite-destructor-50de0-115). Each check counts; the run
prints "<n> checks pass" on success.

Expectations are target-grounded: the four phases in order, the
sentinel-filtered virtual calls, the backwards first-chunk string
disposal, the forwards second-chunk string disposal, the pointer
destroy-then-delete pairs, and the container-state resets -- all
read from the whole-function excerpt in the packet.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from composite_destructor_50de0_115 import (
    CompositeObject,
    Element,
    SENTINEL_SLOT,
    destroy_composite,
)

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def expect_raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def main():
    # Empty object: no calls, no deletes, only the resets.
    check(destroy_composite(CompositeObject("empty")) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "empty object only resets state")

    # Phase 1 alone: sentinel entry skipped, live entry called.
    elem = Element("e0", ("inline", "s0", None), [
        ("live-obj", 0x5d49000), ("skip-obj", SENTINEL_SLOT)])
    check(destroy_composite(CompositeObject(
        "p1", elem_first=[elem], elem_first_count=1)) == [
        ("virtual_call", "e0", "live-obj"),
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "sentinel skipped, live entry called once")

    # Phase 2 order: first-chunk strings freed last-to-first,
    # heap only, size capacity + 1; inline strings skipped.
    elems = [
        Element("a", ("heap", "pa", 4)),
        Element("b", ("inline", "pb", None)),
        Element("c", ("heap", "pc", 0)),
    ]
    check(destroy_composite(CompositeObject(
        "p2", elem_first=elems, elem_first_count=3)) == [
        ("delete_string", "pc", 1), ("delete_string", "pa", 5),
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "first-chunk strings backwards, heap only, cap + 1")

    # Phase 3 order: second-chunk strings freed forwards.
    second = [
        Element("d", ("heap", "pd", 9)),
        Element("e", ("inline", "pe", None)),
        Element("f", ("heap", "pf", 2)),
    ]
    check(destroy_composite(CompositeObject(
        "p3", elem_first=[Element("g", ("inline", "pg", None))] * 8,
        elem_first_count=8, elem_second=second)) == [
        ("reset_elem_count", 0),
        ("delete_string", "pd", 10), ("delete_string", "pf", 3),
        ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "second-chunk strings forwards, heap only")

    # Phase 1 spans chunks: elements 0..7 from the first chunk,
    # element 8 from the second chunk at index 0.
    first = [Element("f%d" % i, ("inline", "s%d" % i, None),
                     [("o%d" % i, 0x5d49000 + i)]) for i in range(8)]
    second_elem = Element("s8", ("inline", "s8", None),
                          [("o8", 0x5d49008)])
    events = destroy_composite(CompositeObject(
        "span", elem_first=first, elem_first_count=8,
        elem_second=[second_elem]))
    calls = [e for e in events if e[0] == "virtual_call"]
    check(calls == [("virtual_call", "f%d" % i, "o%d" % i)
                    for i in range(8)]
          + [("virtual_call", "s8", "o8")],
          "walk spans chunks at index 8")

    # Phase 4: null pointers skipped; each live pointer destroyed
    # then deleted with size 0x290, in order.
    check(destroy_composite(CompositeObject(
        "p4", ptr_first=["p0", None, "p2"],
        ptr_first_count=3)) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("destroy", "p0"), ("delete_pointer", "p0", 0x290),
        ("destroy", "p2"), ("delete_pointer", "p2", 0x290),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "pointer destroy-then-delete pairs, null skipped")

    # Phase 4 spans chunks: pointer 8 from the second chunk.
    ptr_first = ["q%d" % i for i in range(8)]
    events = destroy_composite(CompositeObject(
        "pspan", ptr_first=ptr_first, ptr_first_count=8,
        ptr_second=["q8"]))
    pairs = [e for e in events if e[0] in ("destroy", "delete_pointer")]
    check(pairs == [item for q in ptr_first + ["q8"] for item in
                    (("destroy", q), ("delete_pointer", q, 0x290))],
          "pointer walk spans chunks at index 8")

    # Full order: phase 1 calls, then phase 2, then phase 3,
    # then phase 4, then the resets.
    # Well-formed object: the first chunk holds both walked
    # elements (the walk total is len(second) + first_count, so
    # a second chunk would extend the walk past this chunk).
    obj = CompositeObject(
        "full",
        elem_first=[Element("a", ("heap", "pa", 3),
                            [("oa", 0x5d49000)]),
                    Element("b", ("heap", "pb", 7))],
        elem_first_count=2,
        ptr_first=["r0"], ptr_first_count=1)
    check(destroy_composite(obj) == [
        ("virtual_call", "a", "oa"),
        ("delete_string", "pb", 8), ("delete_string", "pa", 4),
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("destroy", "r0"), ("delete_pointer", "r0", 0x290),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "phases in order on a well-formed object")

    # Input guards: bad kinds, negative counts, wrong types,
    # and walks past a provided chunk all raise.
    expect_raises(lambda: Element("bad", ("heap", "p", True)),
                  "bool heap capacity rejected")
    expect_raises(lambda: Element("bad", ("other", "p", None)),
                  "unknown string kind rejected")
    expect_raises(lambda: Element("bad", ("heap", "p", 1),
                                  [("o", "not-an-int")]),
                  "non-integer slot rejected")
    expect_raises(lambda: CompositeObject("bad", ptr_first=[42]),
                  "non-string pointer token rejected")
    expect_raises(lambda: CompositeObject("bad", elem_first_count=True),
                  "bool first count rejected")
    expect_raises(lambda: destroy_composite(CompositeObject(
        "bad", elem_first=[Element("x", ("inline", "s", None))],
        elem_first_count=1, elem_second=[
            Element("y", ("inline", "t", None))])),
        "element walk past first chunk rejected")
    expect_raises(lambda: destroy_composite(CompositeObject(
        "bad", ptr_first=["a"] * 8, ptr_first_count=9,
        ptr_second=[])),
        "pointer walk past second chunk rejected")
    expect_raises(lambda: destroy_composite("not-an-object"),
                  "non-object input rejected")

    # Native width: counts, capacities and the sentinel slot are
    # qwords, so wide spellings wrap instead of rejecting.
    elem = Element("w", ("heap", "pw", (1 << 64) + 7),
                   [("o1", (1 << 64) + SENTINEL_SLOT)])
    events = destroy_composite(CompositeObject(
        "wide", elem_first=[elem],
        elem_first_count=(1 << 64) + 1,
        ptr_first=["r0"], ptr_first_count=(1 << 64) + 1))
    check(("delete_string", "pw", 8) in events,
          "wide capacity frees 8")
    check(not [e for e in events if e[0] == "virtual_call"],
          "wide sentinel slot skipped")
    check(("destroy", "r0") in events, "wide ptr count reads as 1")
    elem = Element("n", ("heap", "pn", -1))
    events = destroy_composite(CompositeObject(
        "neg", elem_first=[elem], elem_first_count=1))
    check(("delete_string", "pn", 0) in events,
          "capacity -1 frees 0")

    # Phase 3 symmetric branch: wide/negative second-chunk
    # capacities wrap the same way as phase 2.
    second = [Element("w2", ("heap", "pw2", (1 << 64) + 9)),
              Element("n2", ("heap", "pn2", -1))]
    events = destroy_composite(CompositeObject(
        "wide2", elem_first=[Element("g", ("inline", "pg", None))] * 8,
        elem_first_count=8, elem_second=second))
    check(("delete_string", "pw2", 10) in events,
          "wide second-chunk capacity frees 10")
    check(("delete_string", "pn2", 0) in events,
          "second-chunk capacity -1 frees 0")
    # Negative counts mask to huge qwords and fail fast on the
    # walk bounds check instead of looping or reading as empty.
    expect_raises(lambda: destroy_composite(CompositeObject(
        "negcount", elem_first_count=-1)),
        "negative elem count masks huge and raises")
    expect_raises(lambda: destroy_composite(CompositeObject(
        "negptr", ptr_first_count=-1)),
        "negative ptr count masks huge and raises")

    # 0x5d50f72 branches on the wrapped sum before reading any pointer.
    check(destroy_composite(CompositeObject(
        "wrap", ptr_first_count=(1 << 64) - 1, ptr_second=["unread"])) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "zero qword sum skips the pointer walk and preserves resets")


    # Exact shapes: aliases/subclasses/junk names are refused, and
    # a generator of entries is not silently dropped to no calls.
    class StrSub(str):
        pass

    class IntSub(int):
        pass

    expect_raises(lambda: Element(
        "g", ("inline", "s", None), (e for e in [("o", 0x5d49000)])),
        "generator entries refused, not dropped")
    expect_raises(lambda: Element(
        "d", ("inline", "s", None), {("o", 0x5d49000): 1}),
        "dict entries alias refused")
    expect_raises(lambda: CompositeObject("d", ptr_first={"q": 1}),
                  "dict pointer chunk alias refused")
    expect_raises(lambda: CompositeObject(
        "g", ptr_first=(q for q in ["q"])),
        "generator pointer chunk refused")
    expect_raises(lambda: Element("i", ("heap", "p", IntSub(4))),
                  "int-subclass capacity refused")
    expect_raises(lambda: Element(
        "i", ("inline", "s", None), [("o", IntSub(0x5d49000))]),
        "int-subclass slot refused")
    expect_raises(lambda: CompositeObject(
        "i", elem_first_count=IntSub(0)),
        "int-subclass count refused")
    expect_raises(lambda: CompositeObject("s", ptr_first=[StrSub("q")]),
                  "str-subclass pointer token refused")
    expect_raises(lambda: Element(42, ("inline", "s", None)),
                  "junk element name refused")
    expect_raises(lambda: CompositeObject(""),
                  "empty object name refused")
    mutated = CompositeObject("m", ptr_first=["q"], ptr_first_count=2)
    mutated.ptr_first = "ab"
    expect_raises(lambda: destroy_composite(mutated),
                  "mutated string pointer chunk refused")
    mutated = CompositeObject(
        "m", elem_first=[Element("e", ("heap", "p", 4))],
        elem_first_count=1)
    mutated.elem_first[0].string = ["heap", "p", 4]
    expect_raises(lambda: destroy_composite(mutated),
                  "mutated list string triple refused")
    # A slot the walk never reads is not re-validated here.
    unread = CompositeObject("u", ptr_first=["q"], ptr_first_count=1)
    unread.ptr_first.append(42)
    check(("destroy", "q") in destroy_composite(unread),
          "unread pointer slot junk stays unread")

    for field in ("name", "elem_first", "elem_second", "ptr_first",
                  "ptr_second", "elem_first_count",
                  "ptr_first_count"):
        mutated = CompositeObject(
            "m", elem_first=[Element("e", ("heap", "p", 4))],
            elem_first_count=1, ptr_first=["q"], ptr_first_count=1)
        delattr(mutated, field)
        expect_raises(
            lambda mutated=mutated: destroy_composite(mutated),
            "deleted %s refused" % field)
    for field in ("name", "string", "entries"):
        elem = Element("e", ("heap", "p", 4), [("o", 0x5d49000)])
        delattr(elem, field)
        mutated = CompositeObject(
            "m", elem_first=[elem], elem_first_count=1)
        expect_raises(
            lambda mutated=mutated: destroy_composite(mutated),
            "deleted Element %s refused" % field)
    extra = Element("x", ("heap", "p", 4))
    del extra.name
    del extra.string
    del extra.entries
    check(destroy_composite(CompositeObject(
        "u", elem_first=[Element("e", ("inline", "s", None)), extra],
        elem_first_count=1)) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "deleted unread element slots stay unread")

    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)
    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # while an unread element's respelled fields stay unread.
    for field in ("name", "elem_first", "elem_second", "ptr_first",
                  "ptr_second", "elem_first_count", "ptr_first_count"):
        obj = CompositeObject("m")
        respell(obj, field)
        expect_raises(
            lambda obj=obj: destroy_composite(obj),
            "respelled object %s refused" % field)
    for field in ("name", "string", "entries"):
        elem = Element("e", ("heap", "p", 4), [("o", 0x5d49000)])
        respell(elem, field)
        mutated = CompositeObject(
            "m", elem_first=[elem], elem_first_count=1)
        expect_raises(
            lambda mutated=mutated: destroy_composite(mutated),
            "respelled Element %s refused" % field)
    extra = Element("x", ("heap", "p", 4))
    respell(extra, "name")
    respell(extra, "string")
    respell(extra, "entries")
    check(destroy_composite(CompositeObject(
        "u", elem_first=[Element("e", ("inline", "s", None)), extra],
        elem_first_count=1)) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",),
    ], "respelled unread element fields stay unread")

    # Pointer-vector slots are qwords: `test %rbp,%rbp` at 0x5d50f8c
    # skips any zero qword, so 0 and a wide zero are null like None,
    # in either chunk.
    for null in (0, 1 << 64):
        check(destroy_composite(CompositeObject(
            "nullq", ptr_first=["p0", null, "p2"])) == [
            ("reset_elem_count", 0), ("reset_elem_end",),
            ("destroy", "p0"), ("delete_pointer", "p0", 0x290),
            ("destroy", "p2"), ("delete_pointer", "p2", 0x290),
            ("clear_ptr_count", 0), ("reset_ptr_end",),
        ], "zero pointer qword %#x skipped in first chunk" % null)
        check(destroy_composite(CompositeObject(
            "nullq2", ptr_first=[null] * 8, ptr_second=[null, "p9"])) == [
            ("reset_elem_count", 0), ("reset_elem_end",),
            ("destroy", "p9"), ("delete_pointer", "p9", 0x290),
            ("clear_ptr_count", 0), ("reset_ptr_end",),
        ], "zero pointer qword %#x skipped in second chunk" % null)
    # A nonzero qword is no token, and False is not a qword; both the
    # constructor and the teardown refuse them.
    for bad in (1, (1 << 64) + 1, False):
        expect_raises(lambda bad=bad: CompositeObject("b", ptr_first=[bad]),
                      "non-null pointer slot %r refused" % bad)
        mutated = CompositeObject("b", ptr_first=["q"])
        mutated.ptr_first[0] = bad
        expect_raises(lambda mutated=mutated: destroy_composite(mutated),
                      "mutated pointer slot %r refused" % bad)

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
