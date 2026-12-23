"""Tests for the node #115 three-release model (routine 0x5d55830,
RE-001 work item).

Each test pins one observable of the binary behavior: the +0x28,
+0x18, +0x08 release order, the null skip, the packed-sentinel
destroy path, the low-to-zero destructor rule, the high-half gate
on the deleter, and the no-write-back property (the holder fields
keep their objects).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from three_release_55830_115 import RefCounted, release, teardown as run_teardown


def empty_holder():
    return {field: None for field in ("+0x28", "+0x18", "+0x08")}


def test_all_null_releases_nothing():
    assert run_teardown(empty_holder()) == []


def test_order_is_28_then_18_then_08():
    holder = empty_holder()
    holder["+0x28"] = RefCounted("a", 1, 1)
    holder["+0x18"] = RefCounted("b", 1, 1)
    holder["+0x08"] = RefCounted("c", 1, 1)
    assert run_teardown(holder) == [
        ("destructor", "a"), ("deleter", "a"),
        ("destructor", "b"), ("deleter", "b"),
        ("destructor", "c"), ("deleter", "c"),
    ]


def test_null_middle_field_is_skipped():
    holder = empty_holder()
    holder["+0x28"] = RefCounted("a", 1, 1)
    holder["+0x08"] = RefCounted("c", 1, 1)
    assert run_teardown(holder) == [
        ("destructor", "a"), ("deleter", "a"),
        ("destructor", "c"), ("deleter", "c"),
    ]


def test_sentinel_destroys_immediately():
    ref = RefCounted("s", 1, 1)
    holder = empty_holder()
    holder["+0x18"] = ref
    assert run_teardown(holder) == [("destructor", "s"), ("deleter", "s")]
    assert (ref.low, ref.high) == (0, 0)


def test_low_to_zero_calls_destructor_but_high_gate_holds_deleter():
    ref = RefCounted("g", 1, 3)
    holder = empty_holder()
    holder["+0x28"] = ref
    assert run_teardown(holder) == [("destructor", "g")]
    assert (ref.low, ref.high) == (0, 2)


def test_low_nonzero_decrements_without_destroy():
    ref = RefCounted("n", 4, 2)
    holder = empty_holder()
    holder["+0x08"] = ref
    assert run_teardown(holder) == []
    assert (ref.low, ref.high) == (3, 2)


def test_high_reaches_zero_only_then_deleter():
    ref = RefCounted("h", 1, 1)
    holder = empty_holder()
    holder["+0x08"] = ref
    assert run_teardown(holder) == [("destructor", "h"), ("deleter", "h")]
    assert (ref.low, ref.high) == (0, 0)


def test_holder_fields_are_not_cleared():
    holder = empty_holder()
    ref = RefCounted("k", 1, 1)
    holder["+0x18"] = ref
    run_teardown(holder)
    assert holder["+0x18"] is ref


def test_count_halves_read_at_dword_width():
    # Wide halves read as their low dwords: (1, 1) packed sentinel.
    ref = RefCounted("r", (1 << 32) + 1, (1 << 32) + 1)
    events = []
    release(ref, events)
    assert events == [("destructor", "r"), ("deleter", "r")]
    assert (ref.low, ref.high) == (0, 0)
    # -1 reads as the all-ones dword and decrements within it.
    ref = RefCounted("r", -1, 2)
    events = []
    release(ref, events)
    assert events == [] and ref.low == (1 << 32) - 2
    # A count reading as zero on both halves is the zero target.
    ref = RefCounted("r", 1 << 32, 0)
    try:
        release(ref, [])
    except ValueError:
        pass
    else:
        raise AssertionError("zero-reading count accepted")
    ref = RefCounted("r", True, 1)
    try:
        release(ref, [])
    except ValueError:
        pass
    else:
        raise AssertionError("bool count half accepted")


def test_packed_count_halves_are_read_at_dword_width():
    ref = RefCounted("w", 2**32 + 1, 2**32 + 1)
    holder = empty_holder()
    holder["+0x28"] = ref
    assert run_teardown(holder) == [("destructor", "w"), ("deleter", "w")]
    assert (ref.low, ref.high) == (0, 0)

def test_bool_count_half_is_rejected():
    for low, high in ((True, 1), (1, True)):
        try:
            release(RefCounted("b", low, high), [])
        except ValueError:
            continue
        raise AssertionError("bool count half was accepted")


def test_count_halves_use_base_integer_values():
    # An int subclass __and__ must not spell the packed sentinel or a
    # zero count its stored halves do not hold; transparent subclasses
    # remain valid and every half is read at native dword width.
    class Masked(int):
        def __new__(cls, value, masked):
            return int.__new__(cls, value)
        def __init__(self, value, masked):
            self.masked = masked
        def __and__(self, other):
            return self.masked

    cases = (
        (Masked(7, 1), 1, (6, 1), []),
        (1, Masked(7, 1), (0, 6), [("destructor", "m")]),
        (Masked(7, 0), Masked(9, 0), (6, 9), []),
    )
    for low, high, halves, expected in cases:
        ref = RefCounted("m", low, high)
        events = []
        release(ref, events)
        assert (ref.low, ref.high) == halves
        assert type(ref.low) is int and type(ref.high) is int
        assert events == expected

    class Transparent(int):
        pass

    ref = RefCounted("t", Transparent(2**32 + 1), Transparent(2**32 + 1))
    events = []
    release(ref, events)
    assert events == [("destructor", "t"), ("deleter", "t")]
    assert (ref.low, ref.high) == (0, 0)

    for low, high in ((True, 1), (1, False)):
        ref = RefCounted("m", low, high)
        events = []
        try:
            release(ref, events)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted {(low, high)!r}")
        assert events == []
        assert ref.low is low and ref.high is high


def test_lying_subclasses_refused_before_any_release():
    # A holder/ref subclass could spell a target or its counts,
    # and a list subclass could swallow the destructor/deleter
    # events; a lying later field must not leave earlier fields
    # already released.
    class LyingDict(dict):
        def __getitem__(self, key):
            return RefCounted("ghost", 1, 1)

    class LyingRef(RefCounted):
        pass

    class Swallowing(list):
        def append(self, item):
            pass

    try:
        run_teardown(LyingDict())
    except ValueError:
        pass
    else:
        raise AssertionError("lying holder accepted")
    first = RefCounted("a", 1, 1)
    holder = empty_holder()
    holder["+0x28"] = first
    holder["+0x18"] = LyingRef("b", 1, 1)
    try:
        run_teardown(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("lying ref accepted")
    assert (first.low, first.high) == (1, 1)
    ref = RefCounted("c", 1, 1)
    try:
        release(ref, Swallowing())
    except ValueError:
        pass
    else:
        raise AssertionError("swallowing events accepted")
    assert (ref.low, ref.high) == (1, 1)


def test_malformed_later_count_refused_before_any_release():
    # A bool or zero count in a later field must refuse the
    # whole teardown before the first field is released.
    for bad in (RefCounted("b", True, 1), RefCounted("b", 0, 0),
                RefCounted("b", 1.0, 1)):
        first = RefCounted("a", 1, 1)
        holder = empty_holder()
        holder["+0x28"] = first
        holder["+0x18"] = bad
        try:
            run_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed later count accepted")
        assert (first.low, first.high) == (1, 1)


def test_deleted_modelled_fields_refuse_cleanly():
    # A field deleted after construction is a malformed spelling,
    # not a raw AttributeError, on both entry points; a refused
    # teardown leaves the earlier field unreleased.
    for field in ("name", "low", "high"):
        ref = RefCounted("a", 1, 1)
        delattr(ref, field)
        try:
            release(ref, [])
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % field)
        first = RefCounted("first", 1, 1)
        holder = empty_holder()
        holder["+0x28"] = first
        holder["+0x18"] = ref
        try:
            run_teardown(holder)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % field)
        assert (first.low, first.high) == (1, 1)

def test_respelled_refcounted_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled name/low/high refuse before any
    # count moves, on both entry points.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    for field in ("name", "low", "high"):
        ref = respell(RefCounted("a", 1, 1), field)
        events = []
        try:
            release(ref, events)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
        assert events == [] and (ref.low, ref.high) == (1, 1)
        first = RefCounted("first", 1, 1)
        holder = empty_holder()
        holder["+0x28"] = first
        holder["+0x18"] = ref
        try:
            run_teardown(holder)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
        assert (first.low, first.high) == (1, 1)
    ref = RefCounted("a", 1, 1)
    events = []
    release(ref, events)
    assert events == [("destructor", "a"), ("deleter", "a")]


def test_aliased_over_release_refused_before_any_release():
    # The same target in two fields is one object released
    # twice: when its count covers only one release, the
    # second release reaches a zero count, so the whole
    # teardown must refuse before the first field (or an
    # earlier distinct field) is released behind the refusal.
    shared = RefCounted("s", 1, 1)
    holder = empty_holder()
    holder["+0x28"] = shared
    holder["+0x18"] = shared
    try:
        run_teardown(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("aliased over-release accepted")
    assert (shared.low, shared.high) == (1, 1)

    first = RefCounted("a", 1, 1)
    holder = empty_holder()
    holder["+0x28"] = first
    holder["+0x18"] = shared
    holder["+0x08"] = shared
    try:
        run_teardown(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("aliased over-release accepted")
    assert (first.low, first.high) == (1, 1)
    assert (shared.low, shared.high) == (1, 1)

    # A count covering both aliased releases still tears down:
    # the first release decrements low 2 -> 1, the second hits
    # the packed sentinel and destroys exactly once.
    covered = RefCounted("c", 2, 1)
    holder = empty_holder()
    holder["+0x28"] = covered
    holder["+0x18"] = covered
    assert run_teardown(holder) == [
        ("destructor", "c"), ("deleter", "c")]
    assert (covered.low, covered.high) == (0, 0)


def test_refused_dword_values_are_not_rendered_in_refusal_messages():
    # _dword rendered the refused caller-supplied count half with
    # %r, so a value whose __repr__ raises replaced the intended
    # ValueError with its own exception (and any repr side effect
    # ran on the refusal path). The refusal must be static: an
    # exploding-repr low or high half refuses with ValueError and
    # zero repr calls, through both release and teardown, with no
    # events emitted and no count written back.
    class Exploding:
        calls = 0

        def __repr__(self):
            Exploding.calls += 1
            raise RuntimeError("repr must not run on refusal")

    bad = Exploding()
    for ref in (RefCounted("a", bad, 1), RefCounted("a", 1, bad)):
        events = []
        try:
            release(ref, events)
            raise AssertionError("exploding count half did not raise")
        except ValueError:
            pass
        assert events == []
    holder = empty_holder()
    holder["+0x28"] = RefCounted("a", bad, 1)
    try:
        run_teardown(holder)
        raise AssertionError("exploding count half did not raise")
    except ValueError:
        pass
    assert Exploding.calls == 0
    # Ordinary refused values still refuse, and a valid release is
    # unchanged.
    try:
        release(RefCounted("a", "1", 1), [])
        raise AssertionError("string count half did not raise")
    except ValueError:
        pass
    events = []
    release(RefCounted("a", 1, 1), events)
    assert events == [("destructor", "a"), ("deleter", "a")]
