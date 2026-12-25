"""Tests for tools/rebuild_replace_56120_115.py (RE-001, node #115).

Run without pytest (not installed on this VM) by importing the module
and calling every test_* function; verify.py does exactly that.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from rebuild_replace_56120_115 import (
    Dest, NewObject, Ref, Singleton, apply, cleanup_delete, cleanup_full,
    cleanup_resume, incref, release,
)


def test_full_apply_refcounts_and_install():
    a, b = Ref("A", owners=0), Ref("B", owners=0)
    old = NewObject()
    dest = Dest(view="old-view", owner=old)
    events = []
    new = apply(dest, ("a0", a), ("b0", b), Singleton(), events.append)
    assert a.owners == 2, a.owners  # dest copy + subobject copy
    assert b.owners == 2, b.owners  # dest copy + new-object copy
    assert dest.view is new.sub and dest.owner is new
    assert new.sub.table == 0x64D08A8 and new.table == 0x64C9830
    assert new.packed == 0x100000001 and new.singleton_link == "record_a+0x10"
    # 0x5d56183 movups %xmm0,0x20(%rbx) zeroes 16 bytes (+0x20 view AND +0x28 owner)
    # BEFORE 0x5d561f1 reloads 0x28(%rbx), so pre-existing dest.owner is dropped
    # without calling 0x5d350c0.
    assert old.owners == 1 and not getattr(old, "destroyed", False)
    assert ("release", "installed-object") not in events
    assert ("return_no_release",) in events


def test_movups_zeroes_preexisting_owner_without_release():
    old_ref = Ref("old-owner", owners=1)
    dest = Dest(view="stale", owner=old_ref)
    events = []
    new = apply(dest, (None, None), (None, None), Singleton(), events.append)
    assert dest.view is new.sub and dest.owner is new
    assert old_ref.owners == 1 and old_ref.destroyed is False
    assert ("release", "old-owner") not in events
    assert ("destroy", "old-owner") not in events
    assert ("return_no_release",) in events


def test_null_refs_and_null_owner():
    dest = Dest()
    events = []
    new = apply(dest, ("a0", None), ("b0", None), Singleton(), events.append)
    assert events.count(("incref",)) == 0
    assert ("return_no_release",) in events
    assert dest.owner is new and dest.view is new.sub


def test_singleton_lazy_init():
    s = Singleton()
    events = []
    first = s.get(events)
    second = s.get(events)
    assert first is second and s.builds == 1
    assert events == [("singleton_build",)]


def test_subobject_vptr_upgrade():
    dest = Dest()
    events = []
    new = apply(dest, (None, None), (None, None), Singleton(), events.append)
    assert ("sub_init_string_call",) in events
    assert new.sub.table == 0x64D08A8  # middle during init, derived after


def test_cleanup_full_event_order():
    a, b = Ref("A", owners=2), Ref("B", owners=2)
    dest = Dest(a1=a, b1=b, owner=Ref("O", owners=1))
    new = NewObject()
    new.sub.a1 = a
    new.b1 = b
    events = []
    cleanup_full(new, dest, events)
    assert events == [("release", "B"), ("release", "A"),
                      ("base_destroy_sub",), ("delete_new", 0x58),
                      ("release", "O"), ("destroy", "O"),
                      ("release", "B"), ("destroy", "B"),
                      ("release", "A"), ("destroy", "A"),
                      ("unwind_resume",)], events


def test_cleanup_delete_and_resume():
    dest = Dest(a1=Ref("A", owners=1), b1=None, owner=None)
    events = []
    cleanup_delete(NewObject(), dest, events)
    assert events == [("delete_new", 0x58), ("release", "A"), ("destroy", "A"),
                      ("unwind_resume",)], events
    events = []
    cleanup_resume(Dest(a1=Ref("A", owners=2), b1=None, owner=None), events)
    assert events == [("release", "A"), ("unwind_resume",)], events


def test_dest_pairs_copied_verbatim():
    dest = Dest()
    apply(dest, ("x", None), ("y", None), Singleton(), lambda e: None)
    assert (dest.a0, dest.b0) == ("x", "y")


def _assert_raises(exc, fn):
    try:
        fn()
    except exc:
        return
    raise AssertionError(f"expected {exc.__name__}")


def test_apply_refuses_bad_inputs_before_mutating():
    a, old = Ref("A", owners=1), Ref("old", owners=1)
    dest = Dest(a0="keep-a", a1=None, b0="keep-b", owner=old)
    # Malformed src_b: pair A must not be installed or increfed first.
    _assert_raises(ValueError, lambda: apply(
        dest, ("a0", a), ("b0",), Singleton(), lambda e: None))
    assert (dest.a0, dest.a1, dest.b0, dest.owner) == ("keep-a", None, "keep-b", old)
    assert a.owners == 1 and old.owners == 1
    # Non-callable emit / aliased singleton guard: old owner not released.
    _assert_raises(TypeError, lambda: apply(
        dest, ("a0", a), ("b0", None), Singleton(), None))
    bad = Singleton()
    bad.guard = 1
    _assert_raises(TypeError, lambda: apply(
        dest, ("a0", a), ("b0", None), bad, lambda e: None))
    assert dest.owner is old and a.owners == 1 and old.owners == 1


def test_refcount_state_read_exactly():
    _assert_raises(ValueError, lambda: Ref("A", owners=True))
    _assert_raises(ValueError, lambda: Ref("A", owners=1.0))
    _assert_raises(ValueError, lambda: Ref("A", owners=-1))
    _assert_raises(TypeError, lambda: Ref(1, owners=1))

    class RefSub(Ref):
        pass

    dest = Dest()
    _assert_raises(TypeError, lambda: apply(
        dest, ("a0", RefSub("A", owners=1)), ("b0", None),
        Singleton(), lambda e: None))
    assert dest.a0 is None and dest.owner is None


def test_cleanup_refuses_bad_ref_before_releasing():
    a = Ref("A", owners=2)
    dest = Dest(a1=a, owner=Ref("O", owners=1))
    dest.b1 = "not-a-ref"  # corrupted after construction
    new = NewObject()
    new.sub.a1 = a
    events = []
    _assert_raises(TypeError, lambda: cleanup_full(new, dest, events))
    assert a.owners == 2 and events == []


def test_cleanup_refuses_unreleasable_ref_before_releasing():
    # A zero-owner ref late in the sequence used to stop the
    # cleanup halfway: earlier refs already released/destroyed
    # and events recorded, delete/resume never reached. The same
    # ref in two slots needs two owners, not one.
    a, b = Ref("A", owners=2), Ref("B", owners=1)
    dest = Dest(a1=a, b1=b, owner=Ref("O", owners=0))
    new = NewObject()
    new.sub.a1 = a
    new.b1 = b
    events = []
    _assert_raises(ValueError, lambda: cleanup_full(new, dest, events))
    assert a.owners == 2 and b.owners == 1 and events == []
    assert new.sub.table is None
    # One owner shared by new.b1 and dest.b1 cannot cover both
    # releases of the full cleanup.
    shared = Ref("S", owners=1)
    dest = Dest(a1=None, b1=shared, owner=None)
    new = NewObject()
    new.b1 = shared
    events = []
    _assert_raises(ValueError, lambda: cleanup_full(new, dest, events))
    assert shared.owners == 1 and shared.destroyed is False
    assert events == []
    # cleanup_delete must not record delete_new before a resume
    # release it cannot complete.
    dest = Dest(a1=Ref("A", owners=0), b1=None, owner=None)
    events = []
    _assert_raises(ValueError, lambda: cleanup_delete(NewObject(), dest, events))
    assert events == []


def test_release_refuses_zero_owner_ref():
    # A second release after the destroying one (owners already
    # 0) decremented to -1 and recorded a release without ever
    # destroying. Refuse with count and events untouched, for a
    # plain Ref and for an installed object alike.
    ref = Ref("Z", owners=0)
    events = []
    _assert_raises(ValueError, lambda: release(ref, events))
    assert ref.owners == 0 and ref.destroyed is False
    assert events == []
    new = NewObject()
    new.owners = 0
    _assert_raises(ValueError, lambda: release(new, events))
    assert new.owners == 0 and events == []
    # The ordinary final release still destroys at zero.
    ref = Ref("Y", owners=1)
    release(ref, events)
    assert ref.owners == 0 and ref.destroyed is True
    assert events == [("release", "Y"), ("destroy", "Y")]


def test_incref_wraps_as_a_dword():
    # 0x5d56151/0x5d56176/0x5d561e5 are addl on 0x8(%rax).
    ref = Ref("W", owners=0xFFFFFFFE)
    events = []
    incref(ref, events)
    assert ref.owners == 0xFFFFFFFF
    incref(ref, events)
    assert ref.owners == 0 and events == [("incref", "W")] * 2
    # apply takes two references per pair: the dest copy and the
    # new object's copy.
    a, b = Ref("A", owners=0xFFFFFFFF), Ref("B", owners=0xFFFFFFFE)
    apply(Dest(), ("a0", a), ("b0", b), Singleton(), lambda e: None)
    assert a.owners == 1 and b.owners == 0


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
