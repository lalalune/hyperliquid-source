"""Tests for the node #115 derived-class destructor pair model
(tools/derived_destructor_55970_115.py, RE-001 work item).

Run by importing this module and calling each test_* function (pytest
is not installed on this VM, so the packet checker invokes them
directly).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from derived_destructor_55970_115 import (
    BASE_VPTR,
    DERIVED_VPTR,
    MIDDLE_VPTR,
    Obj,
    Ref,
    complete_destroy,
    deleting_destroy,
)
import derived_destructor_55970_115 as _mod0645


def test_deleting_adds_self_free_only():
    vec = (True, [], 0)
    a = complete_destroy(Obj(vec))
    b = deleting_destroy(Obj(vec))
    assert a.frees == [("buffer", 0)]
    assert b.frees == [("buffer", 0), ("self", 0x48)]
    assert not a.self_freed and b.self_freed
    assert a.vptr == b.vptr == BASE_VPTR


def test_order_derived_then_middle_then_vector():
    r38 = Ref("r38", strong=1)
    r28 = Ref("r28", strong=1)
    vec = (True, [(True, 10)], 64)
    obj = deleting_destroy(Obj(vec, ptr28=r28, ptr38=r38))
    assert obj.frees == [("destroy", "r38"), ("destroy", "r28"),
                         ("elem", 0, 11), ("buffer", 64), ("self", 0x48)]
    assert r38.destroyed and r28.destroyed


def test_null_ref_fields_are_noops():
    obj = complete_destroy(Obj((True, [(False, 0)], 32)))
    assert obj.frees == [("buffer", 32)]


def test_short_string_frees_nothing():
    obj = complete_destroy(Obj((True, [(False, 0), (False, 0)], 48)))
    assert obj.frees == [("buffer", 48)]


def test_heap_string_uses_capacity_plus_one():
    obj = complete_destroy(Obj((True, [(True, 0), (True, 15), (True, 100)], 96)))
    assert obj.frees == [("elem", 0, 1), ("elem", 1, 16),
                         ("elem", 2, 101), ("buffer", 96)]


def test_null_vector_frees_nothing():
    obj = complete_destroy(Obj((False, [], 0)))
    assert obj.frees == []


def test_surviving_ref_is_not_destroyed():
    r = Ref("shared", strong=3)
    obj = complete_destroy(Obj((False, [], 0), ptr38=r))
    assert obj.frees == []
    assert not r.destroyed
    assert r.packed == 2


def test_special_packed_value_destroys():
    r = Ref("special", strong=1, weak=1)
    assert r.packed == 0x100000001
    obj = complete_destroy(Obj((False, [], 0), ptr28=r))
    assert obj.frees == [("destroy", "special")]
    assert r.destroyed and r.packed == 0


def test_vptr_constants():
    assert (DERIVED_VPTR, MIDDLE_VPTR, BASE_VPTR) == (
        0x64D08A8, 0x64CF200, 0x64D3430)


def test_null_vector_with_elements_is_an_error():
    try:
        complete_destroy(Obj((False, [(True, 5)], 0)))
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_fields_read_at_native_width():
    # Ref halves are dwords: strong 2**32+1 releases to 0 and
    # destroys; weak 2**32+1 packs as weak 1.
    r = Ref("wide", strong=(1 << 32) + 1, weak=(1 << 32) + 1)
    assert r.packed == 0x100000001
    obj = complete_destroy(Obj((False, [], True), ptr38=r))
    assert obj.frees == [("destroy", "wide")]
    # Heap capacity and buffer_size are qwords; short capacity and
    # null-vector buffer_size stay unread.
    obj = complete_destroy(Obj((True, [(True, (1 << 64) + 7),
                                        (True, -1), (False, True)],
                                (1 << 64) + 64)))
    assert obj.frees == [("elem", 0, 8), ("elem", 1, 0), ("buffer", 64)]
    for bad in (Ref("b", strong=True),):
        try:
            complete_destroy(Obj((False, [], 0), ptr38=bad))
        except ValueError:
            pass
        else:
            raise AssertionError("bool strong accepted")


def test_repeated_release_decrements_stored_count():
    frees = []
    r = Ref("x", strong=2, weak=0)
    r.release(frees)
    assert frees == [] and r.packed == 1 and r.strong == 1
    r.release(frees)
    assert frees == [("destroy", "x")]
    r.release(frees)
    assert frees == [("destroy", "x")]
    frees = []
    r = Ref("y", strong=1)
    r.release(frees)
    r.release(frees)
    assert frees == [("destroy", "y")]
    frees = []
    r = Ref("s", strong=1, weak=1)
    r.release(frees)
    r.release(frees)
    assert frees == [("destroy", "s")]


def test_bool_buffer_size_refusal_appends_no_frees():
    obj = Obj((True, [(True, 7)], True))
    try:
        complete_destroy(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("bool buffer_size accepted")
    assert obj.frees == []


def test_release_updates_weak_half_after_destroy():
    # 0x5d350c0 branches to 0x5d35070 on the last strong reference.
    # The packed (1,1) case clears both words before the callback.
    for weak in (0, 1, 2, 0xFFFFFFFF, (1 << 32) + 2):
        ref = Ref("node", 1, weak)
        seen = []

        class Trace(list):
            def append(self, event):
                seen.append((ref.strong, ref.weak))
                super().append(event)

        trace = Trace()
        ref.release(trace)
        before = weak & 0xFFFFFFFF
        assert trace == [("destroy", "node")]
        assert seen == [(0, 0 if before == 1 else before)]
        assert ref.weak == (before - 1) & 0xFFFFFFFF
        assert ref.packed == ref.weak << 32
        assert ref.deleted == (before == 1)


def test_exact_shapes_and_validate_before_destroying():
    class VecTuple(tuple):
        pass

    class ElemList(list):
        pass

    class IntSubclass(int):
        pass

    def refused(obj, *refs):
        try:
            complete_destroy(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed object accepted: %r"
                                 % (obj.vec,))
        # Nothing was destroyed or recorded on the way to refusal.
        assert obj.frees == [] and obj.vptr is None
        assert not obj.self_freed
        for ref in refs:
            assert not ref.destroyed and not ref.deleted

    good_vec = (True, [(True, 7)], 32)
    # A malformed vector must not leave the derived ref destroyed.
    r38 = Ref("r38", strong=1)
    refused(Obj((True, [(True, 7)], True), ptr38=r38), r38)
    r38 = Ref("r38", strong=1)
    refused(Obj((1, [(True, 7)], 32), ptr38=r38), r38)
    # A malformed middle ref must not leave the derived ref destroyed.
    r38, r28 = Ref("r38", strong=1), Ref("r28", strong=True)
    refused(Obj(good_vec, ptr28=r28, ptr38=r38), r38, r28)
    # Container aliases: subclass triple/list, dict/generator
    # elements, list element pairs, int flag spellings.
    for vec in (VecTuple(good_vec),
                [True, [(True, 7)], 32],
                (True, ElemList([(True, 7)]), 32),
                (True, {(True, 7): 1}, 32),
                (True, (e for e in [(True, 7)]), 32),
                (True, [[True, 7]], 32),
                (True, [(1, 7)], 32),
                (True, [(0, 7)], 32),
                (True, [(True, IntSubclass(7))], 32),
                (False, {}, 0),
                (0, [], 0)):
        r38 = Ref("r38", strong=1)
        refused(Obj(vec, ptr38=r38), r38)
    # Ref fields: non-Ref, int-subclass counts, junk name.
    for bad in (object(), Ref("b", strong=IntSubclass(1)),
                Ref(7, strong=1)):
        obj = Obj(good_vec, ptr38=bad)
        try:
            complete_destroy(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed ref accepted")
        assert obj.frees == [] and obj.vptr is None
    # Unread arms stay unread; a valid walk is unchanged.
    r38 = Ref("r38", strong=1, weak=1)
    obj = deleting_destroy(Obj(
        (True, [(False, "junk"), (True, 7)], 32), ptr38=r38))
    assert obj.frees == [("destroy", "r38"), ("elem", 1, 8),
                         ("buffer", 32), ("self", 0x48)]
    obj = complete_destroy(Obj((False, [], "junk")))
    assert obj.frees == [] and obj.vptr == BASE_VPTR


def test_deleted_fields_refused_before_destroying():
    def refused(obj, *refs):
        try:
            complete_destroy(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted field accepted")
        assert obj.__dict__.get("frees", []) == []
        assert obj.__dict__.get("vptr") is None
        for ref in refs:
            assert not ref.destroyed

    for field in ("vec", "frees", "ptr28", "ptr38"):
        r38 = Ref("r38", strong=1)
        obj = Obj((True, [(True, 7)], 32), ptr38=r38)
        delattr(obj, field)
        refused(obj, r38)
    for field in ("name", "strong", "weak"):
        r38 = Ref("r38", strong=1)
        delattr(r38, field)
        refused(Obj((True, [], 0), ptr38=r38), r38)
        try:
            r38.release([])
        except ValueError:
            pass
        else:
            raise AssertionError("deleted Ref field released")
    obj = Obj((True, [], 0))
    del obj.vptr
    del obj.self_freed
    assert complete_destroy(obj).frees == [("buffer", 0)]


def test_respelled_stored_field_keys_refused():
    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)
    def refused(obj, refs=()):
        try:
            complete_destroy(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled field accepted")
        assert obj.__dict__.get("frees", []) == []
        assert obj.__dict__.get("vptr") is None
        for ref in refs:
            assert not ref.destroyed

    for field in ("vec", "frees", "ptr28", "ptr38"):
        r38 = Ref("r38", strong=1)
        obj = Obj((True, [(True, 7)], 32), ptr38=r38)
        respell(obj, field)
        refused(obj, (r38,))
    for field in ("name", "strong", "weak"):
        r38 = Ref("r38", strong=1)
        respell(r38, field)
        refused(Obj((True, [], 0), ptr38=r38), (r38,))
        try:
            r38.release([])
        except ValueError:
            pass
        else:
            raise AssertionError("respelled Ref field released")
    # vptr/self_freed are written, never read, on this arm.
    obj = Obj((True, [], 0))
    respell(obj, "vptr")
    respell(obj, "self_freed")
    assert complete_destroy(obj).frees == [("buffer", 0)]


def test_ref_destroyed_deleted_flags_must_be_exact_bools():
    # destroyed/deleted are written only on destroy arms: a deleted
    # or junk flag used to survive a surviving release (strong 2 -> 1)
    # or the destroy-but-not-delete arm (strong 1, weak 2) instead of
    # refusing before any mutation, like the other Ref fields.
    class Resp(str):
        pass

    def respell(ref, field):
        ref.__dict__[Resp(field)] = ref.__dict__.pop(field)

    for flag in ("destroyed", "deleted"):
        for mutate in ("delete", "respell", "junk", "int"):
            r38 = Ref("r38", strong=1, weak=2)
            if mutate == "delete":
                delattr(r38, flag)
            elif mutate == "respell":
                respell(r38, flag)
            elif mutate == "junk":
                setattr(r38, flag, "junk")
            else:
                setattr(r38, flag, 1)
            obj = Obj((True, [], 0), ptr38=r38)
            try:
                complete_destroy(obj)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "%s %s flag accepted" % (mutate, flag))
            assert obj.frees == [] and obj.vptr is None
            assert (r38.strong, r38.weak) == (1, 2)
            try:
                r38.release([])
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "%s %s flag released" % (mutate, flag))
    # Exact flags still release normally on every arm.
    r38 = Ref("r38", strong=2)
    complete_destroy(Obj((True, [], 0), ptr38=r38))
    assert r38.strong == 1 and not r38.destroyed and not r38.deleted


def test_pinned_constants_refused_0645():
    # Vptr tables rebound spelled another stage
    # table, OBJECT_SIZE rebound sized the self-free
    # another way, SPECIAL_PACKED rebound sent the
    # strong-1/weak-1 count down the generic arm
    # (destroy sink sees weak still 1 instead of
    # both halves zeroed), a narrowed MASK32 wrapped
    # each refcount half at another width, and a
    # narrowed MASK64 masked capacities/buffer size.
    # A refused destruction destroys nothing.
    names = ('DERIVED_VPTR', 'MIDDLE_VPTR', 'BASE_VPTR',
             'OBJECT_SIZE', 'SPECIAL_PACKED', 'MASK64', 'MASK32')
    saved = {name: getattr(_mod0645, name) for name in names}
    try:
        for field in names:
            obj = Obj((True, [], 0))
            setattr(_mod0645, field, object())
            try:
                deleting_destroy(obj)
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0645, field, saved[field])
            assert obj.frees == [] and obj.vptr is None
            assert not obj.self_freed
        ref = Ref("r", strong=1, weak=1)
        _mod0645.SPECIAL_PACKED = 0
        try:
            ref.release([])
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("tampered SPECIAL_PACKED released")
        finally:
            _mod0645.SPECIAL_PACKED = saved['SPECIAL_PACKED']
        assert (ref.strong, ref.weak) == (1, 1)
        assert not ref.destroyed and not ref.deleted
        del _mod0645.OBJECT_SIZE
        obj = Obj((True, [], 0))
        try:
            deleting_destroy(obj)
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted OBJECT_SIZE accepted")
        assert obj.frees == [] and obj.vptr is None
    finally:
        for name, value in saved.items():
            setattr(_mod0645, name, value)
    obj = deleting_destroy(Obj((True, [(True, 0x100)], 0x100)))
    assert obj.frees == [("elem", 0, 0x101), ("buffer", 0x100),
                         ("self", 0x48)]
    assert obj.vptr == BASE_VPTR and obj.self_freed
    ref = Ref("r", strong=1, weak=1)
    frees = []
    ref.release(frees)
    assert frees == [("destroy", "r")]
    assert (ref.strong, ref.weak) == (0, 0)
    assert ref.destroyed and ref.deleted
