"""Tests for tools/sibling_driver_115.py (node #115 sibling drain
driver 0x5f140c0 with its wrapper, pre-call and lazy-init callee).

Run with pytest, or directly: ``python3 tests/test_sibling_driver_115.py``
prints ALL TESTS PASSED when every check passes.
"""

import json
from decimal import Decimal
from fractions import Fraction
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from sibling_driver_115 import (DEFAULT_SLOT, drive, lazy_init,
                                pre_call, wrapper)

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / "RE-001-sibling-driver-115"


def make_world(counter=0, first_flag=0, flag=0, slot=DEFAULT_SLOT,
               lazy_inner=None, lazy_flag=0):
    calls = []
    outer = {"inner": {"position": "pos", "counter": 5, "sum": 100},
             "counter": counter, "first_flag": first_flag, "flag": flag}
    collection = {
        "dispatch_object": {"slot": slot},
        "lazy": {"inner": lazy_inner, "cb_arg": "cb-arg",
                 "flag": lazy_flag},
    }

    def prepare(o, c, p):
        calls.append(("prepare", o is outer, c is collection, p))

    def refresh(o):
        calls.append(("refresh", o is outer))

    def dispatch(obj):
        calls.append(("dispatch", obj is collection["dispatch_object"]))

    def callback(inner, arg):
        calls.append(("callback", inner, arg))

    def drain(inner, coll, pred):
        calls.append(("drain", pred))
        return 7  # driver ignores it; its return is always 1

    def pre_call_fn(inner, coll):
        node = pre_call(inner, coll, lambda c: 3,
                        lambda n, pos: calls.append(("hook", n, pos)))
        calls.append(("pre_call_node", node))
        return node

    def wrapper_fn(inner, coll, pred):
        calls.append(("wrapper", pred))
        return wrapper(inner, coll, pred, pre_call_fn, drain)

    return outer, collection, calls, prepare, refresh, dispatch, \
        callback, wrapper_fn


def test_null_lazy_inner_skips_flag():
    arg = {"inner": None}
    calls = []
    lazy_init(arg, lambda *args: calls.append(args))
    assert not calls and arg == {"inner": None}


def test_first_flag_is_store_only_and_clear_uses_refreshed_byte():
    for before, after, refreshed, expected in (
            (0, 1, 257, 0), (1, 2, 258, 258), (0xffffffff, 0, 256, 256)):
        outer, coll, calls, prepare, _, dispatch, cb, wrap = make_world(counter=before)
        del outer["flag"], outer["first_flag"]
        seen = []

        def refresh(obj):
            seen.append((obj["counter"], obj.get("first_flag"), "flag" in obj))
            obj["flag"] = refreshed

        assert drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb) == 1
        assert seen == [(after, 1 if after == 1 else None, False)]
        assert ("first_flag" in outer) == (after == 1)
        assert outer["flag"] == expected


def test_full_sequence_first_run():
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(lazy_inner={"first": "f", "field20": 0})
    result = drive(outer, coll, 9, prepare, wrap, dispatch, refresh, cb)
    assert result == 1
    kinds = [c[0] for c in calls]
    assert kinds == ["prepare", "wrapper", "hook", "pre_call_node",
                     "drain", "callback", "refresh"], kinds
    assert outer["counter"] == 1
    assert outer["first_flag"] == 1
    # The drain received 0, not the driver's predicate argument 9.
    assert calls[4] == ("drain", 0)
    assert coll["lazy"]["flag"] == 1


def test_dispatch_skipped_for_default_fires_for_override():
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(slot="override-slot")
    drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
    assert ("dispatch", True) in calls
    outer2, coll2, calls2, p2, r2, d2, cb2, w2 = make_world()
    drive(outer2, coll2, 0, p2, w2, d2, r2, cb2)
    assert not any(c[0] == "dispatch" for c in calls2)


def test_dispatch_skipped_for_default_slot_qword_spellings():
    # The slot qword at [dispatch_object + 0x50] is compared
    # against the .got default 0x5f04d50, so integer spellings
    # of that address -- including wide ones -- skip dispatch,
    # while the neighbouring address still dispatches.
    for slot, dispatched in ((0x5F04D50, False),
                             ((1 << 64) + 0x5F04D50, False),
                             ((1 << 64) + 0x5F04D51, True)):
        outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
            make_world(slot=slot)
        drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
        assert any(c[0] == "dispatch" for c in calls) == dispatched, slot


def test_counter_second_run_leaves_first_flag():
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(counter=1, first_flag=0)
    drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
    assert outer["counter"] == 2
    assert outer["first_flag"] == 0


def test_counter_wraps_32_bit():
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(counter=0xFFFFFFFF)
    drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
    assert outer["counter"] == 0
    assert outer["first_flag"] == 0


def test_flag_conditional_clear():
    for start, expected in ((1, 0), (0, 0), (2, 2), (255, 255)):
        outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
            make_world(flag=start)
        drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
        assert outer["flag"] == expected, (start, outer["flag"])


def test_prepare_swap_changes_wrapped_inner():
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world()
    new_inner = {"position": "new-pos", "counter": 0, "sum": 0}
    seen = {}

    def swapping_prepare(o, c, p):
        o["inner"] = new_inner

    def recording_wrapper(inner, c, p):
        seen["inner"] = inner
        return wrap(inner, c, p)

    drive(outer, coll, 0, swapping_prepare, recording_wrapper,
          dispatch, refresh, cb)
    assert seen["inner"] is new_inner
    assert new_inner["counter"] == 1
    assert new_inner["sum"] == 3


def test_pre_call_effects():
    inner = {"position": "pos", "counter": 10, "sum": 2**64 - 5}
    hooks = []
    node = pre_call(inner, "coll", lambda c: 7,
                    lambda n, pos: hooks.append((n, pos)))
    assert node == {"collection": "coll"}
    assert hooks == [(node, "pos")]
    assert inner["counter"] == 11
    assert inner["sum"] == 2  # 64-bit wrapping addition


def test_lazy_init_arms():
    # Null inner: flag untouched, no callback.
    arg = {"inner": None, "cb_arg": "x", "flag": 0}
    seen = []
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert arg["flag"] == 0 and seen == []
    # Flag already set: flag untouched, no callback.
    arg = {"inner": {"first": "f", "field20": 0}, "cb_arg": "x",
           "flag": 1}
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert arg["flag"] == 1 and seen == []
    # First qword null but +0x20 nonzero: callback runs, flag set.
    inner = {"first": None, "field20": 4}
    arg = {"inner": inner, "cb_arg": "x", "flag": 0}
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert seen == [(inner, "x")] and arg["flag"] == 1
    # Both null/zero: no callback, but the flag is still set.
    seen.clear()
    arg = {"inner": {"first": None, "field20": 0}, "cb_arg": "x",
           "flag": 0}
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert seen == [] and arg["flag"] == 1


def test_flag_native_byte_width():
    # Outer flag is a byte: 257 reads as 1 and is cleared, 256 as 0.
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(flag=257)
    assert drive(outer, coll, 0, prepare, wrap, dispatch, refresh,
                 cb) == 1
    assert outer["flag"] == 0, outer
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(flag=256, lazy_flag=256,
                   lazy_inner={"first": "f", "field20": 0})
    assert drive(outer, coll, 0, prepare, wrap, dispatch, refresh,
                 cb) == 1
    assert outer["flag"] == 256 and coll["lazy"]["flag"] == 1
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(flag=True)
    try:
        drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
    except ValueError:
        pass
    else:
        raise AssertionError("bool flag not rejected")


def test_flag_refusal_is_static_for_exploding_repr():
    class Exploding:
        def __repr__(self):
            raise RuntimeError("repr exploded")

    # Lazy flag arm.
    arg = {"inner": {"first": 1, "field20": 0}, "cb_arg": 0,
           "flag": Exploding()}
    try:
        lazy_init(arg, lambda i, a: None)
    except ValueError:
        pass
    else:
        raise AssertionError("exploding-repr lazy flag not refused")
    # Outer flag arm (read after refresh in drive()).
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(flag=Exploding())
    try:
        drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
    except ValueError:
        pass
    else:
        raise AssertionError("exploding-repr outer flag not refused")


def test_packet_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["artifact_sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5f140c0", "0x5f14090", "0x5f127b0",
                      "0x5f127f6", "0x605e860"], starts
    assert records["census"]["0x5f140c0"]["direct_calls"] == \
        ["0x5e83a33", "0x5e8aba9", "0x5ed1c20"]


def test_native_width_exactness():
    # Counters/sum/field20 are native qwords (outer counter a
    # dword): bool must not alias 1; field20 stays unread when the
    # first qword is non-null.
    for inner in ({"position": "p", "counter": True, "sum": 0},
                  {"position": "p", "counter": 0, "sum": True}):
        try:
            pre_call(inner, {}, lambda c: 3, lambda n, pos: None)
        except ValueError:
            pass
        else:
            raise AssertionError("bool inner field not refused")
    untouched = {"position": "p", "counter": 7, "sum": 9}
    hook_calls = []
    try:
        pre_call(untouched, {}, lambda c: True,
                 lambda n, pos: hook_calls.append(pos))
    except ValueError:
        pass
    else:
        raise AssertionError("bool aggregate result not refused")
    assert untouched == {"position": "p", "counter": 7, "sum": 9}
    assert hook_calls == []
    arg = {"inner": {"first": None, "field20": True},
           "cb_arg": None, "flag": 0}
    try:
        lazy_init(arg, lambda i, a: None)
    except ValueError:
        pass
    else:
        raise AssertionError("bool field20 not refused")
    seen = []
    arg = {"inner": {"first": "x", "field20": True},
           "cb_arg": None, "flag": 0}
    lazy_init(arg, lambda i, a: seen.append(i))
    assert len(seen) == 1 and arg["flag"] == 1
    outer, collection, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(counter=True)
    try:
        drive(outer, collection, None, prepare, wrap, dispatch,
              refresh, cb)
    except ValueError:
        pass
    else:
        raise AssertionError("bool outer counter not refused")


def test_lazy_first_null_qword_spelling():
    # [inner] is a qword: a plain 0 (or 2**64 wrapping to it) is
    # the null the binary tests, not only None, so with field20
    # also zero the callback must not run (flag still set), and
    # with field20 nonzero it runs exactly as for None.
    for null_first in (0, 2**64):
        seen = []
        arg = {"inner": {"first": null_first, "field20": 0},
               "cb_arg": "x", "flag": 0}
        lazy_init(arg, lambda i, a: seen.append((i, a)))
        assert seen == [] and arg["flag"] == 1
        inner = {"first": null_first, "field20": 4}
        arg = {"inner": inner, "cb_arg": "x", "flag": 0}
        lazy_init(arg, lambda i, a: seen.append((i, a)))
        assert seen == [(inner, "x")] and arg["flag"] == 1


def test_lazy_inner_null_qword_spelling():
    # [arg] is a qword pointer: a plain 0 (or 2**64 wrapping to
    # it) is the null inner the binary returns on, not only None,
    # so the flag is left untouched and no callback runs -- the
    # same arm test_null_lazy_inner_skips_flag pins for None.
    for null_inner in (0, 2**64):
        arg = {"inner": null_inner, "cb_arg": "x", "flag": 0}
        calls = []
        lazy_init(arg, lambda *args: calls.append(args))
        assert calls == [] and arg["flag"] == 0
        # The null arm returns before the flag byte is read.
        arg = {"inner": null_inner}
        lazy_init(arg, lambda *args: calls.append(args))
        assert calls == [] and arg == {"inner": null_inner}




def test_exact_dict_shapes_and_callable_callees():
    class D(dict):
        pass

    class S(str):
        pass

    class LyingEq:
        def __eq__(self, other):
            return True

    def expect(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    inner = {"position": "p", "counter": 0, "sum": 0}
    expect(lambda: pre_call(D(inner), {}, lambda c: 3,
                            lambda n, pos: None),
           "dict-subclass inner accepted")
    expect(lambda: pre_call(dict(inner), {}, "bogus",
                            lambda n, pos: None),
           "non-callable aggregate accepted")
    expect(lambda: pre_call(dict(inner), {}, lambda c: 3, "bogus"),
           "non-callable hook accepted")
    expect(lambda: wrapper(inner, {}, 0, "bogus", lambda *a: 7),
           "non-callable pre_call_fn accepted")
    expect(lambda: wrapper(inner, {}, 0, lambda *a: None, "bogus"),
           "non-callable drain accepted")
    expect(lambda: lazy_init(D(inner=None), lambda *a: None),
           "dict-subclass lazy arg accepted")
    arg = {"inner": D(first="f", field20=0), "cb_arg": "x", "flag": 0}
    expect(lambda: lazy_init(arg, lambda *a: None),
           "dict-subclass lazy inner accepted")
    assert arg["flag"] == 0
    arg = {"inner": {"first": "f", "field20": 0}, "cb_arg": "x",
           "flag": 0}
    expect(lambda: lazy_init(arg, "bogus"),
           "non-callable callback accepted")
    assert arg["flag"] == 0
    # Unread callees stay unread: flag already set, default slot,
    # and null lazy inner never call callback/dispatch.
    lazy_init({"inner": {"first": "f", "field20": 0}, "flag": 1},
              "bogus")
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world()
    assert drive(outer, coll, 0, prepare, wrap, "bogus", refresh,
                 "bogus") == 1
    # A lying slot spelling dispatches instead of skipping.
    for slot in (S(DEFAULT_SLOT), LyingEq()):
        outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
            make_world(slot=slot)
        drive(outer, coll, 0, prepare, wrap, dispatch, refresh, cb)
        assert ("dispatch", True) in calls, slot
    # Dict-subclass outer/collection refuse before prepare runs,
    # and a non-callable dispatch on the override arm refuses.
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world()
    expect(lambda: drive(D(outer), coll, 0, prepare, wrap, dispatch,
                         refresh, cb),
           "dict-subclass outer accepted")
    expect(lambda: drive(outer, D(coll), 0, prepare, wrap, dispatch,
                         refresh, cb),
           "dict-subclass collection accepted")
    assert calls == []
    outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
        make_world(slot="override-slot")
    expect(lambda: drive(outer, coll, 0, prepare, wrap, "bogus",
                         refresh, cb),
           "non-callable dispatch accepted")



def test_respelled_field_keys_refuse():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    def expect_refused(fn, what):
        try:
            fn()
        except (KeyError, ValueError):
            pass
        else:
            raise AssertionError(what)
    # Pre-call and lazy-init fields.
    expect_refused(lambda: pre_call(
        respell({"position": "p", "counter": 1, "sum": 2}, "counter"),
        None, lambda c: 3, lambda n, pos: None),
        "respelled pre-call counter accepted")
    expect_refused(lambda: lazy_init(
        respell({"inner": {"first": 1, "field20": 0}, "cb_arg": 0,
                 "flag": 0}, "flag"), lambda i, a: None),
        "respelled lazy flag accepted")
    expect_refused(lambda: lazy_init(
        {"inner": respell({"first": 1, "field20": 0}, "first"),
         "cb_arg": 0, "flag": 0}, lambda i, a: None),
        "respelled lazy first accepted")
    # Null lazy inner: the flag stays unread, respelled or not.
    arg = {"inner": None, Resp("flag"): 0}
    lazy_init(arg, lambda i, a: (_ for _ in ()).throw(
        AssertionError("callback called")))
    # Driver fields, one respelled record at a time.
    for mutate in (
            lambda o, c: respell(o, "inner"),
            lambda o, c: respell(c, "dispatch_object"),
            lambda o, c: respell(c["dispatch_object"], "slot"),
            lambda o, c: respell(c, "lazy"),
            lambda o, c: respell(o, "counter"),
            lambda o, c: respell(o, "first_flag")):
        outer, coll, calls, prepare, refresh, dispatch, cb, wrap = \
            make_world()
        mutate(outer, coll)
        expect_refused(lambda: drive(outer, coll, 0, prepare, wrap,
                                     dispatch, refresh, cb),
                       "respelled driver field accepted")

def test_lazy_first_refuses_inexact_numeric_spellings():
    # [inner] is a qword pointer or an opaque token: a bool,
    # int-subclass, float, complex, Decimal or Fraction spelling
    # is neither. False/0.0/Decimal(0) compare as the null qword
    # yet read as live, so the callback ran on a null slot even
    # with field20 zero; refuse them like the sibling models.
    class Zero(int):
        pass

    for bad in (False, True, Zero(0), Zero(7), 0.0, 1.5, 0j,
                Decimal(0), Decimal(1), Fraction(0, 1),
                Fraction(1, 1)):
        seen = []
        arg = {"inner": {"first": bad, "field20": 0},
               "cb_arg": "x", "flag": 0}
        try:
            lazy_init(arg, lambda i, a: seen.append((i, a)))
        except ValueError:
            pass
        else:
            raise AssertionError("inexact numeric first accepted: %r"
                                 % (bad,))
        assert seen == [] and arg["flag"] == 0
        # The same spelling as the inner pointer itself refuses
        # before the flag byte is read.
        arg = {"inner": bad, "cb_arg": "x", "flag": 0}
        try:
            lazy_init(arg, lambda i, a: seen.append((i, a)))
        except ValueError:
            pass
        else:
            raise AssertionError("inexact numeric inner accepted: %r"
                                 % (bad,))
        assert seen == [] and arg["flag"] == 0
    # Exact-int wide-zero and opaque tokens keep their arms.
    seen = []
    arg = {"inner": {"first": 1 << 64, "field20": 0},
           "cb_arg": "x", "flag": 0}
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert seen == [] and arg["flag"] == 1
    inner = {"first": "f", "field20": 0}
    arg = {"inner": inner, "cb_arg": "x", "flag": 0}
    lazy_init(arg, lambda i, a: seen.append((i, a)))
    assert seen == [(inner, "x")] and arg["flag"] == 1


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


def main():
    for test in TESTS:
        test()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
