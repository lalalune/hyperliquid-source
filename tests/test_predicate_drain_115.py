"""Tests for tools/predicate_drain_115.py (node #115 predicate drain).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from predicate_drain_115 import drain, transfer  # noqa: E402

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-predicate-drain-115"


def make_payload(refcount=1):
    return {"refcount": refcount}


def make_collection(count=0):
    return {"count": count, "inline": [], "vector": []}


def test_predicate_false_at_once_pops_nothing():
    obj = {"list2": [make_payload()], "size": 1}
    coll = make_collection()
    target = [100]
    assert drain(obj, coll, target, 0, lambda o, a: 0, lambda p: 9) == 0
    assert len(obj["list2"]) == 1 and obj["size"] == 1
    assert coll["inline"] == [] and target == [100]


def test_predicate_true_but_empty_list_returns_zero():
    obj = {"list2": [], "size": 0}
    coll = make_collection()
    assert drain(obj, coll, [50], 0, lambda o, a: 1, lambda p: 9) == 0


def test_single_pop_transfers_and_returns_one():
    payload = make_payload(1)
    obj = {"list2": [payload], "size": 1}
    coll = make_collection()
    target = [100]
    assert drain(obj, coll, target, 0, lambda o, a: 1, lambda p: 30) == 1
    assert obj["list2"] == [] and obj["size"] == 0
    assert coll["inline"] == [payload] and coll["count"] == 1
    assert target == [70]


def test_pop_order_is_last_first():
    first, middle, last = make_payload(1), make_payload(1), make_payload(1)
    obj = {"list2": [first, middle, last], "size": 3}
    coll = make_collection()
    seen = []

    def aggregate(payload):
        seen.append(payload)
        return 0

    assert drain(obj, coll, [0], 0, lambda o, a: 1, aggregate) == 1
    assert seen == [last, middle, first]
    assert coll["inline"] == [last, middle, first]


def test_drain_stops_when_predicate_turns_false():
    obj = {"list2": [make_payload(1), make_payload(1), make_payload(1)],
           "size": 3}
    coll = make_collection()
    calls = {"n": 0}

    def predicate(o, a):
        calls["n"] += 1
        return 1 if calls["n"] <= 2 else 0

    assert drain(obj, coll, [0], 0, predicate, lambda p: 0) == 1
    assert len(obj["list2"]) == 1 and obj["size"] == 1


def test_size_field_decrements_per_pop():
    obj = {"list2": [make_payload(1), make_payload(1)], "size": 2}
    drain(obj, make_collection(), [0], 0, lambda o, a: 1, lambda p: 0)
    assert obj["size"] == 0


def test_size_mismatch_guard_raises():
    obj = {"list2": [make_payload(1)], "size": 5}
    try:
        drain(obj, make_collection(), [0], 0, lambda o, a: 1, lambda p: 0)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_transfer_positive_refcount_is_noop():
    payload = make_payload(2)
    coll = make_collection()
    target = [100]
    assert transfer(target, coll, payload, lambda p: 40) is False
    assert payload["refcount"] == 1
    assert coll["inline"] == [] and coll["count"] == 0 and target == [100]


def test_transfer_zero_refcount_still_transfers():
    # The binary proceeds when the decremented count is <= 0, so a
    # count of 0 (decremented to -1) transfers, not just a count of 1.
    payload = make_payload(0)
    coll = make_collection()
    target = [100]
    assert transfer(target, coll, payload, lambda p: 25) is True
    assert coll["inline"] == [payload] and target == [75]


def test_transfer_inline_boundary_and_vector_overflow():
    coll = make_collection(count=7)
    target = [1000]
    first = make_payload(1)
    assert transfer(target, coll, first, lambda p: 10) is True
    assert coll["inline"] == [first] and coll["count"] == 8
    second = make_payload(1)
    assert transfer(target, coll, second, lambda p: 10) is True
    assert coll["vector"] == [second] and coll["count"] == 8
    assert target == [980]


def test_transfer_subtracts_aggregate_return():
    coll = make_collection()
    target = [55]
    transfer(target, coll, make_payload(1), lambda p: 55)
    assert target == [0]


def test_native_width_refcount_count_predicate_and_subtract():
    # Refcount is a dword: mov 0x70(%rdx),%eax / sub $1,%eax /
    # mov %eax,0x70(%rdx) / test %eax,%eax / jle at
    # 0x5f13e0a..0x5f13e1a. 0x1_00000001 decrements to 0 and
    # transfers; 0x80000001 decrements to the signed-negative
    # 0x80000000 and transfers; 0x80000000 decrements to the
    # signed-positive 0x7fffffff and does not. The subtraction
    # target is a qword (sub %rdx,(%rax) at 0x5f13e55) and wraps.
    payload = make_payload(0x1_00000001)
    coll = make_collection()
    target = [10]
    assert transfer(target, coll, payload, lambda p: 25) is True
    assert payload["refcount"] == 0
    assert coll["inline"] == [payload] and coll["count"] == 1
    assert target == [(10 - 25) & ((1 << 64) - 1)]

    payload = make_payload(0x80000001)
    coll = make_collection()
    assert transfer([0], coll, payload, lambda p: 0) is True
    assert payload["refcount"] == 0x80000000

    payload = make_payload(0x80000000)
    coll = make_collection()
    assert transfer([0], coll, payload, lambda p: 0) is False
    assert payload["refcount"] == 0x7FFFFFFF
    assert coll["inline"] == [] and coll["vector"] == []

    # Collection count is a qword compared unsigned against 7
    # (mov (%rsi),%rax / cmp $7,%rax / ja at 0x5f13e28..0x5f13e35):
    # 2**64 reads as 0 and appends inline, 2**64 + 8 reads as 8
    # and appends to the overflow vector.
    coll = make_collection(count=1 << 64)
    payload = make_payload(1)
    assert transfer([0], coll, payload, lambda p: 0) is True
    assert coll["inline"] == [payload] and coll["count"] == 1

    coll = make_collection(count=(1 << 64) + 8)
    payload = make_payload(1)
    assert transfer([0], coll, payload, lambda p: 0) is True
    assert coll["vector"] == [payload] and coll["count"] == 8

    # The predicate result is tested as one byte (test %al,%al at
    # 0x5f14078): 0x100 stops the drain, 0x101 runs it.
    obj = {"list2": [make_payload()], "size": 1}
    coll = make_collection()
    assert drain(obj, coll, [0], 0, lambda o, a: 0x100,
                 lambda p: 0) == 0
    assert len(obj["list2"]) == 1 and coll["inline"] == []

    obj = {"list2": [make_payload()], "size": 1}
    coll = make_collection()
    assert drain(obj, coll, [0], 0, lambda o, a: 0x101,
                 lambda p: 0) == 1
    assert obj["list2"] == [] and len(coll["inline"]) == 1


def test_fields_and_returns_are_exact_integers():
    # Bool must not alias 1/0 and float/str/None must raise the
    # model-only ValueError, not TypeError or a silent transfer.
    for bad in (True, False, 1.0, "1", None):
        payload = make_payload(bad)
        coll = make_collection()
        try:
            transfer([100], coll, payload, lambda p: 1)
        except ValueError:
            pass
        else:
            raise AssertionError("bad refcount accepted: %r" % (bad,))
        assert payload["refcount"] is bad
        assert coll["inline"] == [] and coll["vector"] == []

    # Malformed count / target / aggregate return on the transfer
    # arm: nothing is stored or appended.
    for coll, target, agg in (
            (make_collection(count=True), [100], lambda p: 1),
            (make_collection(), [True], lambda p: 1),
            (make_collection(), [100], lambda p: True),
            (make_collection(), [100], lambda p: 1.5)):
        payload = make_payload(1)
        try:
            transfer(target, coll, payload, agg)
        except ValueError:
            pass
        else:
            raise AssertionError("bad transfer field accepted")
        assert payload["refcount"] == 1
        assert coll["inline"] == [] and coll["vector"] == []

    # Still-positive refcount arm leaves count/target/aggregate
    # unread: malformed values there do not raise.
    payload = make_payload(2)
    assert transfer([True], make_collection(count="x"), payload,
                    lambda p: "x") is False
    assert payload["refcount"] == 1

    # Predicate return and size are exact integers too.
    obj = {"list2": [make_payload()], "size": True}
    try:
        drain(obj, make_collection(), [0], 0, lambda o, a: 1,
              lambda p: 0)
    except ValueError:
        pass
    else:
        raise AssertionError("bool size accepted")
    obj = {"list2": [make_payload()], "size": 1}
    try:
        drain(obj, make_collection(), [0], 0, lambda o, a: True,
              lambda p: 0)
    except ValueError:
        pass
    else:
        raise AssertionError("bool predicate return accepted")
    assert len(obj["list2"]) == 1 and obj["size"] == 1


def test_packet_records_match_windows():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5f14000", "0x5f13e00"]
    for name in ("function_0x5f14000.txt", "function_0x5f13e00.txt",
                 "frames.txt", "records.json"):
        assert (PACKET / name).exists()
    census = records["census"]
    assert census["drain_0x5f14000"]["direct_calls"] == ["0x5f141b4"]
    assert census["transfer_0x5f13e00"]["tail_jumps"] == ["0x5f1435f"]


def test_exact_container_shapes():
    # Objects, collections and payloads are plain dicts and
    # the buffers/target plain lists: a dict subclass spells
    # fields, a tuple buffer crashes append/pop/store with a
    # raw AttributeError/TypeError after earlier stores, and
    # missing fields crash with a raw KeyError.
    class LyingDict(dict):
        def __getitem__(self, k):
            return self._spell[k]

        def __contains__(self, k):
            return k in self._spell

    lying_payload = LyingDict()
    lying_payload._spell = {"refcount": 1}
    coll = make_collection()
    try:
        transfer([100], coll, lying_payload, lambda p: 1)
    except ValueError:
        pass
    else:
        raise AssertionError("lying payload not refused")
    assert coll["inline"] == []

    for payload in ([1], 5, {}):
        try:
            transfer([100], make_collection(), payload, lambda p: 1)
        except ValueError:
            pass
        else:
            raise AssertionError("bad payload accepted: %r" % (payload,))

    # A refused transfer arm stores and appends nothing: the
    # destination buffer, target shape and aggregate callable
    # are all validated before any store.
    for coll, target, agg in (
            ({"count": 0, "inline": (), "vector": []}, [100],
             lambda p: 1),
            ({"count": 9, "inline": [], "vector": "x"}, [100],
             lambda p: 1),
            (make_collection(), (100,), lambda p: 1),
            (make_collection(), [], lambda p: 1),
            (make_collection(), [100], "aggregate")):
        payload = make_payload(1)
        try:
            transfer(target, coll, payload, agg)
        except ValueError:
            pass
        else:
            raise AssertionError("bad transfer shape accepted")
        assert payload["refcount"] == 1

    lying_coll = LyingDict()
    lying_coll._spell = make_collection()
    try:
        transfer([100], lying_coll, make_payload(1), lambda p: 1)
    except ValueError:
        pass
    else:
        raise AssertionError("lying collection not refused")

    # The still-positive arm keeps the collection, target and
    # aggregate unread, malformed shapes included.
    payload = make_payload(2)
    assert transfer((100,), {"count": "x", "inline": (), "vector": ()},
                    payload, "aggregate") is False
    assert payload["refcount"] == 1


def test_drain_refusals_leave_the_object_unpopped():
    # A refused transfer must not leave the payload popped and
    # the size decremented behind it, whether the refusal is a
    # malformed buffer or a malformed aggregate return.
    for coll, agg in (
            ({"count": 0, "inline": (), "vector": []}, lambda p: 1),
            (make_collection(), lambda p: True)):
        payload = make_payload(1)
        obj = {"list2": [payload], "size": 1}
        try:
            drain(obj, coll, [100], 0, lambda o, a: 1, agg)
        except ValueError:
            pass
        else:
            raise AssertionError("bad drain transfer accepted")
        assert obj["list2"] == [payload] and obj["size"] == 1
        assert payload["refcount"] == 1

    # Container shapes at drain entry and per pop.
    for obj in ({"list2": (make_payload(),), "size": 1},
                {"list2": [5], "size": 1},
                {"list2": []}):
        try:
            drain(obj, make_collection(), [0], 0, lambda o, a: 1,
                  lambda p: 0)
        except ValueError:
            pass
        else:
            raise AssertionError("bad drain object accepted: %r" % (obj,))
    try:
        drain({"list2": [make_payload()], "size": 1}, make_collection(),
              [0], 0, "predicate", lambda p: 0)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable predicate not refused")

    # The predicate receives the object: a size it rewrites to
    # a non-integer refuses at the pop instead of being stored.
    obj = {"list2": [make_payload()], "size": 1}

    def mutating_predicate(o, a):
        o["size"] = 1.5
        return 1

    try:
        drain(obj, make_collection(), [0], 0, mutating_predicate,
              lambda p: 0)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated size not refused")
    assert obj["list2"] != [] and obj["size"] == 1.5


def test_respelled_field_keys_refuse_and_unread_arms_stay_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    # Respelled object/payload fields refuse before any pop.
    for obj in (respell({"list2": [make_payload()], "size": 1}, "list2"),
                respell({"list2": [make_payload()], "size": 1}, "size"),
                {"list2": [respell(make_payload(), "refcount")],
                 "size": 1}):
        try:
            drain(obj, make_collection(), [100], 0, lambda o, a: 1,
                  lambda p: 0)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled field key accepted")
    # Respelled collection fields refuse on the transfer arm, with
    # the payload still in the object.
    for coll in (respell(make_collection(), "count"),
                 respell(make_collection(), "inline")):
        obj = {"list2": [make_payload(1)], "size": 1}
        try:
            drain(obj, coll, [100], 0, lambda o, a: 1, lambda p: 0)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled collection key accepted")
        assert len(obj["list2"]) == 1 and obj["size"] == 1
    # An aggregate respelling the count key refuses before the pop.
    coll = make_collection()
    obj = {"list2": [make_payload(1)], "size": 1}
    def respelling_aggregate(payload):
        respell(coll, "count")
        return 0
    try:
        drain(obj, coll, [100], 0, lambda o, a: 1, respelling_aggregate)
    except ValueError:
        pass
    else:
        raise AssertionError("respelled count store accepted")
    assert len(obj["list2"]) == 1 and coll["inline"] == []
    # Still-positive arm: collection fields stay unread, respelled
    # or not, and only the exact refcount store lands.
    payload = make_payload(3)
    coll = respell(make_collection(), "count")
    assert transfer([100], coll, payload, lambda p: 0) is False
    assert payload == {"refcount": 2}

def test_aggregate_mutation_refuses_before_any_store_or_pop():
    # The aggregate is a callback: mutating the operands it was
    # validated against must refuse with ValueError, not crash
    # raw after half the stores landed or act on stale reads.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("aggregate mutation accepted")

    # Clearing the subtraction target crashed the final store
    # with IndexError after refcount/count/append had landed.
    payload, coll, target = make_payload(1), make_collection(), [100]
    def clearing_aggregate(p):
        target.clear()
        return 5
    refuses(lambda: transfer(target, coll, payload, clearing_aggregate))
    assert payload == {"refcount": 1}
    assert coll == make_collection() and target == []

    # Rebinding the destination left the payload appended to a
    # list the collection no longer holds; rewriting the
    # target/count/refcount was overwritten from stale reads.
    for mutate in (lambda coll, target, payload: coll.update(inline=[]),
                   lambda coll, target, payload: target.__setitem__(0, 7),
                   lambda coll, target, payload: coll.update(count=3),
                   lambda coll, target, payload: payload.update(refcount=9),
                   lambda coll, target, payload: coll["inline"].append(None)):
        payload, coll, target = make_payload(1), make_collection(), [100]
        def mutating_aggregate(p, mutate=mutate):
            mutate(coll, target, payload)
            return 5
        refuses(lambda: transfer(target, coll, payload,
                                 mutating_aggregate))
        assert payload["refcount"] in (1, 9)
        assert all(item is not payload for item in coll["inline"])
        assert target in ([100], [7])

    # Emptying list2 crashed the drain pop raw; swapping the
    # last payload popped a node nobody transferred.
    for mutate in ("empty", "swap", "resize"):
        payload = make_payload(1)
        obj = {"list2": [payload], "size": 1}
        coll, target = make_collection(), [100]
        def object_aggregate(p, mutate=mutate):
            if mutate == "empty":
                obj["list2"].clear()
                obj["size"] = 0
            elif mutate == "swap":
                obj["list2"][-1] = make_payload(1)
            else:
                obj["size"] = 2
            return 5
        refuses(lambda: drain(obj, coll, target, 0, lambda o, a: 1,
                              object_aggregate))
        assert coll == make_collection() and target == [100]
        assert payload == {"refcount": 1}

    # Control: a non-mutating aggregate transfers as before.
    payload, coll, target = make_payload(1), make_collection(), [100]
    assert transfer(target, coll, payload, lambda p: 5) is True
    assert coll["inline"] == [payload] and coll["count"] == 1
    assert target == [95] and payload == {"refcount": 0}


def main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
