"""Tests for tools/drain_driver_115.py (node #115 drain driver).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from drain_driver_115 import drive, prepare, refresh  # noqa: E402

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-drain-driver-115"


def make_outer(flag=0, refcount=1, items=None):
    inner = {"refcount": refcount, "list": list(items or [])}
    return {"inner": inner, "flag": flag, "agg": None, "nonempty": None}


def test_sequence_prepare_then_drain_then_refresh_then_flag():
    order = []
    outer = make_outer(flag=1, refcount=1, items=["a"])

    def prep(o):
        order.append("prepare")
        return prepare(o, lambda o, i: None, lambda n: None)

    def drain(inner, coll, arg):
        order.append("drain")
        assert inner is outer["inner"]
        assert coll == "coll" and arg == "pred"
        return 1

    def refr(o):
        order.append("refresh")
        refresh(o, lambda inner: 42)

    assert drive(outer, "coll", "pred", prep, drain, refr) == 1
    assert order == ["prepare", "drain", "refresh"]
    assert outer["agg"] == 42 and outer["nonempty"] == 1
    assert outer["flag"] == 0


def test_prepare_swap_changes_drain_object():
    outer = make_outer(flag=0, refcount=2, items=["x"])
    old = outer["inner"]
    seen = {}

    def move(o, inner):
        assert inner is old
        return {"refcount": 1, "list": ["y"]}

    def drain(inner, coll, arg):
        seen["inner"] = inner
        return 0

    result = drive(outer, "coll", "pred",
                   lambda o: prepare(o, move, lambda n: None),
                   drain,
                   lambda o: refresh(o, lambda inner: 7))
    assert result == 0
    assert seen["inner"] is outer["inner"] and seen["inner"] is not old
    assert old["refcount"] == 1 and "released" not in old
    assert outer["agg"] == 7 and outer["nonempty"] == 1


def test_prepare_swap_decrements_without_releasing():
    # From prepare alone the destroy-on-zero branch cannot trigger:
    # count 1 takes the fast path, count 2 decrements to 1, count 0
    # decrements to -1. Both arms below pin the decrement with no
    # release flag, matching the binary's branches.
    for start, expected in ((2, 1), (0, -1)):
        outer = make_outer(flag=0, refcount=start, items=[])
        old = outer["inner"]
        drive(outer, "coll", "pred",
              lambda o: prepare(o, lambda o, i: {"refcount": 5, "list": []},
                                lambda n: None),
              lambda inner, coll, arg: 0,
              lambda o: refresh(o, lambda inner: 0))
        assert old["refcount"] == expected and "released" not in old


def test_prepare_fast_path_calls_neither_move_nor_init():
    outer = make_outer(flag=0, refcount=1, items=["a"])
    calls = []
    result = prepare(outer,
                     lambda o, i: calls.append("move") or {},
                     lambda n: calls.append("init"))
    assert result is outer["inner"] and calls == []


def test_flag_one_clears_zero_and_other_unchanged():
    for flag, expected in ((1, 0), (0, 0), (2, 2), (255, 255)):
        outer = make_outer(flag=flag, refcount=1, items=[])
        drive(outer, "coll", "pred",
              lambda o: prepare(o, lambda o, i: {}, lambda n: None),
              lambda inner, coll, arg: 1,
              lambda o: refresh(o, lambda inner: 0))
        assert outer["flag"] == expected, flag


def test_drain_result_passes_through_and_refresh_empty_list():
    outer = make_outer(flag=0, refcount=1, items=[])
    result = drive(outer, "coll", "pred",
                   lambda o: prepare(o, lambda o, i: {}, lambda n: None),
                   lambda inner, coll, arg: 0,
                   lambda o: refresh(o, lambda inner: 99))
    assert result == 0
    assert outer["nonempty"] == 0 and outer["agg"] == 99


def test_cmpxchg_reads_the_byte_after_refresh():
    for flag, expected in ((257, 0), (-255, 0), (258, 2), (256, 0), (-1, 255)):
        outer = make_outer(flag=1)
        seen = []

        def update(o):
            seen.append(o["flag"])
            o["flag"] = flag

        result = drive(outer, "coll", "pred", lambda o: None,
                       lambda inner, coll, arg: 7, update)
        assert seen == [1] and result == 7
        assert outer["flag"] == expected


def test_flag_read_at_byte_width():
    # The flag is the byte at outer + 0x01: 256 is byte 0 (left
    # as 0), 257 is byte 1 (cleared), 258 is byte 2 (unchanged),
    # -1 is byte 255 (unchanged).
    for flag, expected in ((256, 0), (257, 0), (258, 2), (-1, 255)):
        outer = make_outer(flag=flag, refcount=1, items=[])
        drive(outer, "coll", "pred",
              lambda o: prepare(o, lambda o, i: {}, lambda n: None),
              lambda inner, coll, arg: 1,
              lambda o: refresh(o, lambda inner: 0))
        assert outer["flag"] == expected, flag
    outer = make_outer(flag=1.0, refcount=1, items=[])
    try:
        drive(outer, "coll", "pred", lambda o: None,
              lambda inner, coll, arg: 0, lambda o: None)
    except ValueError:
        return
    raise AssertionError("expected ValueError for a non-integer flag")


def test_publish_before_init_and_release_after():
    outer = make_outer(refcount=0x80000000)
    old = outer["inner"]
    new = {"refcount": 1, "list": []}

    def init(current):
        assert outer["inner"] is current is new
        assert old["refcount"] == 0x80000000

    assert prepare(outer, lambda o, i: new, init) is new
    assert old["refcount"] == 0x7fffffff
    fast = make_outer(refcount=(1 << 32) + 1)
    assert prepare(fast, None, None) is fast["inner"]


def test_reload_after_aggregate_and_refresh():
    for flag, expected in ((257, 0), (258, 2), (-1, 255)):
        outer = make_outer(flag=258, items=["old"])
        initial = outer["inner"]

        def aggregate(inner):
            assert inner is initial and outer["flag"] == 2
            outer["inner"] = {"refcount": 1, "list": []}
            outer["flag"] = flag
            return (1 << 64) + 5

        result = drive(outer, None, None, lambda o: None,
                       lambda *args: (1 << 32) + 10, lambda o: refresh(o, aggregate))
        assert result == 10
        assert outer["agg"] == 5 and outer["nonempty"] == 0
        assert outer["flag"] == expected


def test_bool_flag_and_refcount_rejected_before_any_call():
    for flag in (True, False):
        outer = make_outer(flag=flag, refcount=1, items=[])
        calls = []
        try:
            drive(outer, "coll", "pred",
                  lambda o: calls.append("prepare"),
                  lambda inner, coll, arg: calls.append("drain"),
                  lambda o: calls.append("refresh"))
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for a bool flag")
        assert calls == [] and outer["flag"] is flag
    for refcount in (True, False, 1.0):
        outer = make_outer(flag=0, refcount=refcount, items=[])
        old = outer["inner"]
        calls = []
        try:
            prepare(outer,
                    lambda o, i: calls.append("move") or {},
                    lambda n: calls.append("init"))
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for a bad refcount")
        assert calls == [] and outer["inner"] is old
        assert old["refcount"] is refcount or old["refcount"] == refcount


def test_int_subclass_flag_and_refcount_rejected():
    class Alias(int):
        def __new__(cls, spelled, reported):
            obj = super().__new__(cls, spelled)
            obj.reported = reported
            return obj

        def __and__(self, mask):
            return self.reported & mask

    # A flag spelled 0 reporting byte 1 must not be cleared as 1,
    # and a refcount spelled 2 reporting 1 must not take the
    # copy-on-write fast path; both are refused before any call.
    outer = make_outer(flag=Alias(0, 1), refcount=1, items=[])
    calls = []
    try:
        drive(outer, "coll", "pred",
              lambda o: calls.append("prepare"),
              lambda inner, coll, arg: calls.append("drain"),
              lambda o: calls.append("refresh"))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a subclass flag")
    assert calls == []
    for refcount in (Alias(2, 1), Alias(1, 2)):
        outer = make_outer(flag=0, refcount=refcount, items=[])
        calls = []
        try:
            prepare(outer,
                    lambda o, i: calls.append("move") or {},
                    lambda n: calls.append("init"))
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for subclass refcount")
        assert calls == [] and outer["inner"]["refcount"] is refcount
    # A subclass swapped in during init is refused at the decrement
    # read instead of aliasing the released count.
    outer = make_outer(flag=0, refcount=2, items=[])
    old = outer["inner"]

    def init(new):
        old["refcount"] = Alias(2, 1)

    try:
        prepare(outer, lambda o, i: {"refcount": 1, "list": []}, init)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError at decrement read")


def test_bool_and_subclass_aggregate_and_drain_results_rejected():
    class EvilAnd(int):
        def __new__(cls, value):
            return super().__new__(cls, value)

        def __and__(self, mask):
            return 0

    # The aggregate value stored at outer + 0x20 is a qword: True
    # must not alias 1 and a subclass __and__ must not corrupt the
    # native-width mask (5 read as 0). Non-integers pass through.
    for value in (True, False, EvilAnd(5)):
        outer = make_outer(flag=0, refcount=1, items=[])
        try:
            refresh(outer, lambda inner, v=value: v)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for aggregate %r" % (value,))
        assert outer["agg"] is None
    outer = make_outer(flag=0, refcount=1, items=[])
    refresh(outer, lambda inner: (1 << 64) + 5)
    assert outer["agg"] == 5
    refresh(outer, lambda inner: "opaque")
    assert outer["agg"] == "opaque"
    # The drain result in EAX is a dword, read the same way.
    for popped in (True, False, EvilAnd(7)):
        outer = make_outer(flag=0, refcount=1, items=[])
        try:
            drive(outer, "coll", "pred", lambda o: None,
                  lambda inner, coll, arg, v=popped: v, lambda o: None)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for drain %r" % (popped,))
    outer = make_outer(flag=0, refcount=1, items=[])
    assert drive(outer, "coll", "pred", lambda o: None,
                 lambda inner, coll, arg: (1 << 32) + 10,
                 lambda o: None) == 10


def test_plain_dict_shapes_read_exactly():
    # State shapes are documented as plain dicts (inner list a plain
    # list). A dict subclass can fabricate field reads and discard
    # stores, so the model would report effects that never landed:
    # a lying outer flag/inner, a write-discarding outer (flag clear,
    # agg/nonempty and inner swap all lost), a lying inner refcount
    # taking the fast path, a discarded refcount decrement/release,
    # and a list subclass spelling nonempty for an empty list.
    class LyingDict(dict):
        def __getitem__(self, key):
            return self.fake[key]
    class DiscardDict(dict):
        def __setitem__(self, key, value):
            pass
    class LyingList(list):
        def __bool__(self):
            return True
        __len__ = lambda self: 1

    calls = []
    outer = LyingDict(inner={"refcount": 1, "list": []}, flag=1,
                      agg=None, nonempty=0)
    outer.fake = {"inner": {"refcount": 1, "list": []}, "flag": 1,
                  "agg": None, "nonempty": 0}
    try:
        drive(outer, "c", "p", lambda o: calls.append("prepare"),
              lambda *a: calls.append("drain"),
              lambda o: calls.append("refresh"))
        raise AssertionError("dict-subclass outer not refused")
    except ValueError:
        pass
    assert calls == []

    inner = LyingDict(refcount=2, list=[])
    inner.fake = {"refcount": 1, "list": []}
    outer = {"inner": inner, "flag": 0, "agg": None, "nonempty": 0}
    try:
        prepare(outer, lambda o, i: calls.append("move") or {},
                lambda n: calls.append("init"))
        raise AssertionError("dict-subclass inner not refused")
    except ValueError:
        pass
    assert calls == [] and outer["inner"] is inner

    # Swap arm: move/init validated and the fresh inner must be a
    # plain dict before it is published or init runs.
    outer = make_outer(flag=0, refcount=2, items=[])
    old = outer["inner"]
    try:
        prepare(outer, lambda o, i: DiscardDict(refcount=1, list=[]),
                lambda n: calls.append("init"))
        raise AssertionError("dict-subclass new inner not refused")
    except ValueError:
        pass
    assert calls == [] and outer["inner"] is old
    assert old["refcount"] == 2 and "released" not in old
    try:
        prepare(outer, lambda o, i: {"refcount": 1, "list": []}, None)
        raise AssertionError("non-callable init not refused")
    except ValueError:
        pass
    assert outer["inner"] is old and old["refcount"] == 2

    # Refresh: lying inner/list refused before aggregate/writes; an
    # inner swapped in by aggregate is re-checked before agg lands.
    outer = make_outer(flag=0, refcount=1, items=[])
    outer["inner"] = {"refcount": 1, "list": LyingList()}
    try:
        refresh(outer, lambda i: calls.append("agg") or 7)
        raise AssertionError("list-subclass inner list not refused")
    except ValueError:
        pass
    assert calls == [] and outer["agg"] is None
    outer = make_outer(flag=0, refcount=1, items=["x"])
    def swap(inner):
        outer["inner"] = DiscardDict(refcount=1, list=[])
        return 7
    try:
        refresh(outer, swap)
        raise AssertionError("swapped dict-subclass inner not refused")
    except ValueError:
        pass
    assert outer["agg"] is None and outer["nonempty"] is None

    # Drive: callees validated before the flag store; an inner
    # swapped in by prepare is checked before drain runs.
    outer = make_outer(flag=257, refcount=1, items=[])
    try:
        drive(outer, "c", "p", lambda o: None, None, lambda o: None)
        raise AssertionError("non-callable drain not refused")
    except ValueError:
        pass
    assert outer["flag"] == 257
    outer = make_outer(flag=1, refcount=1, items=[])
    def bad_prepare(o):
        o["inner"] = DiscardDict(refcount=1, list=[])
    try:
        drive(outer, "c", "p", bad_prepare,
              lambda *a: calls.append("drain"), lambda o: None)
        raise AssertionError("prepared dict-subclass inner not refused")
    except ValueError:
        pass
    assert calls == []


def test_packet_records_are_semantic_only():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert [w["start"] for w in records["windows"]] == [
        "0x5f14180", "0x5f13f90", "0x5f13450", "0x5f13f72"]
    blob = (PACKET / "records.json").read_text()
    assert "mnemonic" not in blob
    for name in ("function_0x5f14180.txt", "function_0x5f13f90.txt",
                 "function_0x5f13450.txt", "function_0x5f13f72.txt",
                 "frames.txt", "relocations.txt", "verify.py",
                 "export_excerpts.py", "census.py"):
        assert (PACKET / name).exists(), name


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("ALL TESTS PASSED (%d tests)" % len(tests))

