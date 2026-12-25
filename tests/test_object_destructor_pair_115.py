"""Tests for the node #115 destructor pair (tools/object_destructor_pair_115).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (pytest is not installed on this VM).
Each test drives the model end to end: object in, observable event
sequence out.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from object_destructor_pair_115 import (
    ARRAY_OFFSET,
    BASE_DESTRUCTOR,
    DELETING_DESTRUCTOR,
    MEMBER_DESTROY,
    MEMBER_OFFSET,
    OBJECT_SIZE,
    VPTR,
    Object,
    deleting_destroy,
    destroy,
)


def _member_stub(member, events):
    events.append(("member_body", member))


def test_base_installs_vptr():
    obj = Object(array=None, member="m")
    destroy(obj, [], _member_stub)
    assert obj.vptr == 0x64CC5D8 == VPTR


def test_base_calls_member_destroy_once():
    obj = Object(array=None, member="m")
    events = []
    destroy(obj, events, _member_stub)
    assert events[0] == ("member_destroy", MEMBER_DESTROY, MEMBER_OFFSET)
    assert events[1] == ("member_body", "m")
    assert [e for e in events if e[0] == "member_destroy"] == [
        ("member_destroy", 0x605CC30, 0x60)
    ]


def test_base_deletes_non_null_array():
    obj = Object(array="arr", member="m")
    events = []
    destroy(obj, events, _member_stub)
    assert ("delete_array", ARRAY_OFFSET) in events
    assert obj.array_deleted is True
    assert obj.array is None


def test_base_leaves_null_array_alone():
    obj = Object(array=None, member="m")
    events = []
    destroy(obj, events, _member_stub)
    assert not [e for e in events if e[0] == "delete_array"]


def test_base_does_not_free_self():
    obj = Object(array="arr", member="m")
    events = []
    destroy(obj, events, _member_stub)
    assert obj.freed is False
    assert obj.freed_size is None
    assert not [e for e in events if e[0] == "sized_delete_self"]


def test_base_order_member_then_array():
    obj = Object(array="arr", member="m")
    events = []
    destroy(obj, events, _member_stub)
    kinds = [e[0] for e in events]
    assert kinds.index("member_destroy") < kinds.index("delete_array")


def test_deleting_frees_self_with_size():
    obj = Object(array="arr", member="m")
    events = []
    deleting_destroy(obj, events, _member_stub)
    assert obj.freed is True
    assert obj.freed_size == 0x9B0 == OBJECT_SIZE
    assert events[-1] == ("sized_delete_self", 0x9B0)


def test_deleting_order_member_array_self():
    obj = Object(array="arr", member="m")
    events = []
    deleting_destroy(obj, events, _member_stub)
    kinds = [e[0] for e in events]
    assert kinds == [
        "member_destroy",
        "member_body",
        "delete_array",
        "sized_delete_self",
    ]


def test_deleting_with_null_array_still_frees_self():
    obj = Object(array=None, member="m")
    events = []
    deleting_destroy(obj, events, _member_stub)
    assert obj.freed is True
    assert obj.freed_size == 0x9B0
    assert not [e for e in events if e[0] == "delete_array"]


def test_window_addresses():
    assert BASE_DESTRUCTOR == 0x5F10180
    assert DELETING_DESTRUCTOR == 0x5F10D00
    assert MEMBER_DESTROY == 0x605CC30
    assert MEMBER_OFFSET == 0x60
    assert ARRAY_OFFSET == 0x48


def test_returns_none():
    obj = Object(array=None, member="m")
    assert destroy(obj, [], _member_stub) is None
    obj2 = Object(array=None, member="m")
    assert deleting_destroy(obj2, [], _member_stub) is None



def test_array_pointer_read_at_qword_width():
    obj = Object(array=1 << 64, member="m")
    events = []
    destroy(obj, events, _member_stub)
    assert ("delete_array", ARRAY_OFFSET) not in events
    assert obj.array_deleted is False
    obj = Object(array=(1 << 64) + 0x5000, member="m")
    events = []
    deleting_destroy(obj, events, _member_stub)
    assert ("delete_array", ARRAY_OFFSET) in events
    assert obj.array_deleted is True and obj.freed is True
    # Bool array refuses before any teardown side effect.
    obj = Object(array=True, member="m")
    events = []
    try:
        destroy(obj, events, _member_stub)
        raise AssertionError("bool array did not raise")
    except ValueError:
        pass
    assert events == [] and obj.vptr is None
    class I(int):
        pass
    for bad_array in (I(0), I(1 << 64), 0.0):
        obj = Object(array=bad_array, member="m")
        events = []
        try:
            destroy(obj, events, _member_stub)
            raise AssertionError("non-exact array did not raise")
        except ValueError:
            pass
        assert events == [] and obj.vptr is None
        assert obj.array_deleted is False
    obj = Object(array=None, member="m")
    events = []
    try:
        destroy(obj, events, None)
        raise AssertionError("non-callable member_destroy did not raise")
    except ValueError:
        pass
    assert events == [] and obj.vptr is None
    obj = Object(array=None, member="m")
    try:
        destroy(obj, (), _member_stub)
        raise AssertionError("tuple events did not raise")
    except ValueError:
        pass
    assert obj.vptr is None

def test_exact_object_refuses_lying_subclass():
    class Lying(Object):
        @property
        def array(self):
            return None
        @array.setter
        def array(self, value):
            pass
    for fn in (destroy, deleting_destroy):
        events = []
        try:
            fn(Lying(array="arr", member="m"), events, _member_stub)
            raise AssertionError("lying Object did not raise")
        except ValueError:
            pass
        assert events == []

def test_deleted_modelled_fields_refuse_before_effects():
    for fn in (destroy, deleting_destroy):
        for name in ("array", "member"):
            obj = Object(array="arr", member="m")
            delattr(obj, name)
            events = []
            try:
                fn(obj, events, _member_stub)
                raise AssertionError("deleted field did not raise")
            except ValueError:
                pass
            assert events == [] and obj.vptr is None
            assert obj.array_deleted is False and obj.freed is False


def test_respelled_field_keys_refuse_before_effects():
    # A str-subclass key hash-equal to the field name is not the
    # stored field: getattr read the +0x48 array / +0x60 member
    # from it, deleting an array (or destroying a member) that
    # was never stored under the exact field name.
    class S(str):
        pass
    for fn in (destroy, deleting_destroy):
        for name in ("array", "member"):
            obj = Object(array="arr", member="m")
            state = obj.__dict__
            del state[name]
            state[S(name)] = "arr" if name == "array" else "ghost"
            events = []
            try:
                fn(obj, events, _member_stub)
                raise AssertionError("respelled field did not raise")
            except ValueError:
                pass
            assert events == [] and obj.vptr is None
            assert obj.array_deleted is False and obj.freed is False


def test_decimal_fraction_complex_array_spellings_refuse():
    # Decimal/Fraction/complex spellings compare equal to the
    # integer pointer they alias exactly as floats do, and a
    # zero spelling is not the null qword: Decimal(0) array
    # used to read as a live array and run delete[] instead of
    # refusing like 0.0, before any teardown side effect.
    from decimal import Decimal
    from fractions import Fraction

    for bad in (Decimal(0), Fraction(0), complex(0),
                Decimal(1), Fraction(1), 1 + 0j):
        for fn in (destroy, deleting_destroy):
            obj = Object(array=bad, member="m")
            events = []
            try:
                fn(obj, events, _member_stub)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "numeric array spelling accepted: %r" % (bad,))
            assert events == [] and obj.vptr is None
            assert obj.array_deleted is False and obj.freed is False
    # Exact int/str/None controls are unchanged.
    obj = Object(array=0, member="m")
    destroy(obj, [], _member_stub)
    assert obj.array_deleted is False
    obj = Object(array="arr", member="m")
    destroy(obj, [], _member_stub)
    assert obj.array_deleted is True


def _run():
    tests = [
        test_base_installs_vptr,
        test_base_calls_member_destroy_once,
        test_base_deletes_non_null_array,
        test_base_leaves_null_array_alone,
        test_base_does_not_free_self,
        test_base_order_member_then_array,
        test_deleting_frees_self_with_size,
        test_deleting_order_member_array_self,
        test_deleting_with_null_array_still_frees_self,
        test_window_addresses,
        test_returns_none,
        test_array_pointer_read_at_qword_width,
        test_exact_object_refuses_lying_subclass,
        test_deleted_modelled_fields_refuse_before_effects,
        test_respelled_field_keys_refuse_before_effects,
        test_decimal_fraction_complex_array_spellings_refuse,
    ]
    for fn in tests:
        fn()
        print("ok", fn.__name__)
    print("%d tests passed" % len(tests))


if __name__ == "__main__":
    _run()
