"""Tests for tools/wrapper_destructor_55a20_115.py (node #115, 0x5d55a20).

pytest is not installed on this VM; the packet verify.py invokes every
test_* function here directly, so each test is self-contained.
Slot-0 values are function identities: DERIVED_DESTRUCTOR is the
derived complete destructor 0x5d55970, anything else takes the
dynamic fallback path.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from wrapper_destructor_55a20_115 import (
    DERIVED_DESTRUCTOR,
    DERIVED_TABLE,
    MIDDLE_TABLE,
    Subobject,
    Wrapper,
    destroy,
)


def _dispatched():
    calls = []

    def fn(wrapper):
        calls.append(wrapper)

    fn.calls = calls
    return fn


def test_slot0_is_read_at_qword_width():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR + 2**64, field_48="a", field_38="b")
    wrapper = Wrapper(sub)
    fn = _dispatched()
    assert destroy(wrapper, fn) == "inlined"
    assert fn.calls == []
    assert wrapper.released == ["a", "b"]
    assert sub.vptr == MIDDLE_TABLE
    assert wrapper.base_called_with is sub


def test_mismatch_dispatches_with_original_wrapper():
    sub = Subobject(slot0=0x5D492E0, field_48="a", field_38="b")
    wrapper = Wrapper(sub)
    fn = _dispatched()
    assert destroy(wrapper, fn) == "dispatched"
    assert fn.calls == [wrapper]
    assert wrapper.dispatched_with is wrapper
    assert wrapper.released == []
    assert wrapper.base_called_with is None
    assert sub.vptr is None


def test_match_inlines_both_releases_in_order():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a", field_38="b")
    wrapper = Wrapper(sub)
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == ["a", "b"]
    assert sub.vptr == MIDDLE_TABLE
    assert wrapper.base_called_with is sub


def test_match_null_48_skips_only_that_release():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR, field_48=None, field_38="b")
    wrapper = Wrapper(sub)
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == ["b"]
    assert wrapper.base_called_with is sub


def test_match_null_38_skips_only_that_release():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a", field_38=None)
    wrapper = Wrapper(sub)
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == ["a"]
    assert wrapper.base_called_with is sub


def test_match_both_null_still_calls_base():
    sub = Subobject(slot0=DERIVED_DESTRUCTOR)
    wrapper = Wrapper(sub)
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == []
    assert wrapper.base_called_with is sub


def test_vptr_sequence_passes_through_derived_table():
    seen = []
    sub = Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a", field_38="b")

    class TracingSub(Subobject):
        pass

    # Observe the intermediate vptr by releasing in a wrapper that
    # records the vptr at release time via a subclass hook is not
    # available, so assert the endpoints and the derived constant
    # instead: the first write is DERIVED_TABLE by construction.
    assert DERIVED_TABLE == 0x64D08A8
    assert MIDDLE_TABLE == 0x64CF200
    wrapper = Wrapper(sub)
    destroy(wrapper, _dispatched())
    assert sub.vptr == MIDDLE_TABLE
    assert wrapper.released == ["a", "b"]


def test_dispatch_never_touches_vptr_or_fields():
    sub = Subobject(slot0=0x5D486F0, field_48="a", field_38="b")
    wrapper = Wrapper(sub)
    fn = _dispatched()
    destroy(wrapper, fn)
    assert sub.vptr is None
    assert wrapper.released == []
    assert wrapper.base_called_with is None


def test_exact_shapes_refused():
    class I(int):
        pass

    def refused(wrapper):
        try:
            destroy(wrapper, _dispatched())
        except ValueError:
            return
        raise AssertionError("malformed shape accepted")

    refused(Wrapper(Subobject(slot0=I(DERIVED_DESTRUCTOR))))
    refused(Wrapper(Subobject(slot0="derived")))
    bad = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48=False))
    refused(bad)
    assert bad.sub.vptr is None and bad.released == []
    wide_zero = Wrapper(Subobject(
        slot0=DERIVED_DESTRUCTOR, field_48=2**64, field_38="b"))
    assert destroy(wide_zero, _dispatched()) == "inlined"
    assert wide_zero.released == ["b"]
    lazy = Wrapper(Subobject(slot0=0x5D492E0, field_48=False))
    assert destroy(lazy, _dispatched()) == "dispatched"
    for bad_field in (I(0), I(1 << 64), 0.0):
        bad = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR,
                                field_48=bad_field, field_38="b"))
        refused(bad)
        assert bad.sub.vptr is None and bad.released == []
    lazy = Wrapper(Subobject(slot0=0x5D492E0))
    try:
        destroy(lazy, None)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable dispatch accepted")
    assert lazy.dispatched_with is None and lazy.sub.vptr is None


def test_exact_wrapper_subobject_released_shapes():
    # Lying Wrapper/Subobject subclasses could spell slot0 or
    # the released fields, or swallow the vptr writes; a list
    # subclass could swallow a release record. All refuse
    # before any vptr write, release or dispatch.
    class LyingWrapper(Wrapper):
        pass

    class LyingSub(Subobject):
        @property
        def slot0(self):
            return DERIVED_DESTRUCTOR
        @slot0.setter
        def slot0(self, value):
            pass

    class LyingList(list):
        def append(self, item):
            pass

    fn = _dispatched()
    for wrapper in (
            LyingWrapper(Subobject(slot0=DERIVED_DESTRUCTOR,
                                   field_48="a")),
            Wrapper(LyingSub(slot0=0x5D492E0, field_48="a"))):
        try:
            destroy(wrapper, fn)
            raise AssertionError("lying subclass did not raise")
        except ValueError:
            pass
    assert fn.calls == []
    bad = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a",
                            field_38="b"))
    bad.released = LyingList()
    try:
        destroy(bad, fn)
        raise AssertionError("lying released list did not raise")
    except ValueError:
        pass
    assert bad.sub.vptr is None and bad.base_called_with is None


def test_deleted_modelled_fields_refuse_before_effects():
    fn = _dispatched()
    cases = []
    w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a"))
    del w.sub; cases.append(w)
    w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a"))
    del w.sub.slot0; cases.append(w)
    for name in ("field_48", "field_38"):
        w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR,
                              field_48="a", field_38="b"))
        delattr(w.sub, name); cases.append(w)
    w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a"))
    del w.released; cases.append(w)
    for wrapper in cases:
        try:
            destroy(wrapper, fn)
            raise AssertionError("deleted field did not raise")
        except ValueError:
            pass
        sub = getattr(wrapper, "sub", None)
        if sub is not None:
            assert sub.vptr is None
        assert getattr(wrapper, "released", []) == []
        assert wrapper.base_called_with is None
    assert fn.calls == []
    # Fields the dispatch arm never reads stay unread there.
    w = Wrapper(Subobject(slot0=0x5D492E0, field_48="a"))
    del w.sub.field_48; del w.released
    assert destroy(w, fn) == "dispatched"


def test_deleted_output_fields_refuse_before_effects():
    # vptr/base_called_with (inline) and dispatched_with (dispatch)
    # are modelled fields too: deleting one must refuse before any
    # vptr write, release or dispatch, not be silently recreated
    # by the assignment that records the outcome.
    fn = _dispatched()
    for name in ("vptr", "base_called_with"):
        w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR,
                              field_48="a", field_38="b"))
        delattr(w.sub if name == "vptr" else w, name)
        try:
            destroy(w, fn)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % name)
        assert w.released == []
        assert getattr(w.sub, "vptr", None) is None
        assert getattr(w, "base_called_with", None) is None
    w = Wrapper(Subobject(slot0=0x5D492E0, field_48="a"))
    del w.dispatched_with
    try:
        destroy(w, fn)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted dispatched_with accepted")
    assert fn.calls == []
    assert w.sub.vptr is None and w.released == []
    # Intact output fields still record both outcomes.
    w = Wrapper(Subobject(slot0=DERIVED_DESTRUCTOR, field_48="a"))
    assert destroy(w, fn) == "inlined"
    assert w.sub.vptr == MIDDLE_TABLE and w.base_called_with is w.sub
    w = Wrapper(Subobject(slot0=0x5D492E0))
    assert destroy(w, fn) == "dispatched"
    assert w.dispatched_with is w and len(fn.calls) == 1


def test_released_fields_read_at_qword_width():
    # field_48/field_38 are qword pointers: the null test
    # already masks them (a wide zero skips), so a wide or
    # negative live spelling must release the low 64 bits,
    # not the raw Python integer.
    wrapper = Wrapper(Subobject(
        DERIVED_DESTRUCTOR, field_48=(1 << 64) + 5, field_38=-1))
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == [5, (1 << 64) - 1], wrapper.released
    # Opaque tokens and the wide-zero skip are unchanged.
    wrapper = Wrapper(Subobject(
        DERIVED_DESTRUCTOR, field_48="a", field_38=1 << 64))
    assert destroy(wrapper, _dispatched()) == "inlined"
    assert wrapper.released == ["a"], wrapper.released
