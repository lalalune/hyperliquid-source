"""Tests for tools/double_accumulation_115.py (node #115, 0x5f6c750).

Run from the clone root with plain python3 (pytest is not installed on this
VM): python3 tests/test_double_accumulation_115.py
"""

import json
import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from double_accumulation_115 import (  # noqa: E402
    double_to_unsigned_bits,
    group_sum,
    helper,
    index_leaf,
    run,
    unsigned_to_double,
)

PACKET = os.path.join(
    os.path.dirname(__file__), "..", "research", "work-items",
    "RE-001-double-accumulation-115",
)
TWO63 = 1 << 63


def _obj(groups, index, count, level0, cache=0, flag=0):
    return {
        "flag": flag, "groups": groups, "count": count, "level0": level0,
        "index": index, "cache": cache,
    }


def _arg2(count70=0, threshold=0):
    return {"count70": count70, "threshold": threshold}


def test_flag_set_resets_cache():
    obj = _obj([[5]], [0], 3, 0, cache=123, flag=1)
    assert run(obj, _arg2()) is None
    assert obj["cache"] == 0


def test_flag_read_at_native_byte_width():
    # cmpb $0,0xa90(%rdi) at 0x5f6c765 (main) and 0x5f6b726 (helper):
    # a flag of 0x100 has a zero low byte, so neither the early cache
    # reset nor the helper gate fires; 0x101 still reads as set.
    assert helper(_obj([], [], 5, 0, flag=0x100)) == 3
    assert helper(_obj([], [], 5, 0, flag=0x101)) == 0
    obj = _obj([[10, 20]], [0], 2, 1, cache=123, flag=0x100)
    run(obj, _arg2())
    assert obj["cache"] == 30
    obj = _obj([[10, 20]], [0], 2, 1, cache=123, flag=0x101)
    run(obj, _arg2())
    assert obj["cache"] == 0


def test_helper_gate_returns_with_baseline_cache():
    # helper = count - 2 = 0; level0 = 1 > 0, so the loop returns at once.
    obj = _obj([[10, 20]], [0], 2, 1)
    run(obj, _arg2())
    assert obj["cache"] == 30


def test_full_loop_trace():
    # groups: g0=30, g1=5, g2=10; count=4 -> helper=2; level0=0.
    # iter1: acc=60, cache=30+30=60, idx[0]=100 >= 60 -> reset.
    # iter2: acc=5, idx[1]=3 < 5 -> rem=2, count>2 -> g2=10,
    #   cache += (10/5 + 1.0) * 2 = 6 -> 66.
    # iter3: acc=12, idx[2]=20 >= 12 -> reset; iter4: level 3 > 2 -> return.
    obj = _obj([[10, 20], [5], [7, 3]], [100, 3, 20], 4, 0)
    run(obj, _arg2())
    assert obj["cache"] == 66


def test_arg2_threshold_clears_flag_but_double_math_still_adds():
    # arg2 count 5 > N=1 and total 4 < threshold 10: flag dead, total 0.
    # iter1: acc=4, no first-iteration add (flag dead), idx[0]=2 < 4 ->
    #   rem=2, count 3 > 1 -> g2=6, cache += (6/4 + 1.0) * 2 = 5.
    # iter2: acc=8, idx[1]=100 >= 8 -> reset; iter3: level 2 > 1 -> return.
    obj = _obj([[4], [6]], [2, 100], 3, 0)
    run(obj, _arg2(count70=5, threshold=10))
    assert obj["cache"] == 5


def test_arg2_threshold_met_keeps_flag_live():
    # arg2 count 5 > N=1 but total 4 >= threshold 4: flag stays live.
    # iter1: acc=8 (total 4 + group0 sum 4), cache=4+4=8, idx[0]=9 >= 8 -> reset.
    # iter2: level 1 <= 1: acc=0, g=group1=6, acc=6, idx[1]=100 -> reset.
    # iter3: level 2 > 1 -> return.
    obj = _obj([[4], [6]], [9, 100], 3, 0)
    run(obj, _arg2(count70=5, threshold=4))
    assert obj["cache"] == 8


def test_double_math_at_two_to_63_arm():
    # Iter1: total 2**61, acc 2**62, cache 2**62, idx[0]=0 < acc ->
    # rem 2**62, next group sum 2**62 == acc, so the double value is
    # (2**62 / 2**62 + 1.0) * 2**62 = 2**63 exactly, and the >= 2**63
    # conversion arm yields 2**63. Final cache = 2**62 + 2**63.
    obj = _obj([[1 << 61], [1 << 62]], [0, (1 << 64) - 1], 3, 0)
    run(obj, _arg2())
    assert obj["cache"] == (1 << 62) + (1 << 63)


def test_wrapping_group_sum_and_unsigned_index_compare():
    # Group sums wrap mod 2**64; index compare is unsigned, so the huge
    # index resets instead of taking the remainder branch.
    obj = _obj([[(1 << 64) - 1, 2], [3]], [(1 << 64) - 1, 0], 3, 0)
    # iter1: total=1, cache=1+1=2, idx huge >= 2 -> reset.
    # iter2: acc=3, idx[1]=0 < 3 -> rem=3, count 3 > 2 -> group2 missing.
    try:
        run(obj, _arg2())
        raise AssertionError("expected group-range guard")
    except ValueError:
        pass


def test_empty_group0_and_zero_threshold():
    obj = _obj([[]], [7], 2, 0)
    run(obj, _arg2(count70=1, threshold=0))
    assert obj["cache"] == 0


def test_helper_and_leaf():
    assert helper(_obj([], [], 5, 0)) == 3
    assert helper(_obj([], [], 5, 0, flag=1)) == 0
    assert helper(_obj([], [], 1, 0)) == -1
    assert index_leaf(_obj([], [11, 22], 0, 0), 1) == 22
    try:
        index_leaf(_obj([], [11], 0, 0), 1)
        raise AssertionError("expected index-range guard")
    except ValueError:
        pass


def test_double_conversion_arms():
    assert double_to_unsigned_bits(6.0) == 6
    assert double_to_unsigned_bits(float(TWO63)) == TWO63
    assert double_to_unsigned_bits(float(TWO63) + 4096.0) == TWO63 + 4096
    assert double_to_unsigned_bits(math.inf) == 0
    assert double_to_unsigned_bits(math.nan) == TWO63
    assert double_to_unsigned_bits(0.9) == 0  # truncate toward zero



def test_flag_set_leaves_gated_fields_unread():
    # A set flag resets the cache and returns; no other obj or
    # arg2 field is read on that path.
    obj = {"flag": 1, "cache": 123}
    assert run(obj, {}) is None
    assert obj["cache"] == 0
    # The helper likewise returns 0 for a set flag (byte width:
    # 0x101 reads as set) without reading count.
    assert helper({"flag": 1}) == 0
    assert helper({"flag": 0x101}) == 0


def test_threshold_unread_when_arg2_gate_does_not_fire():
    # count70 == N is not >, so the threshold is never compared;
    # the pass proceeds with the group-0 baseline as the cache.
    obj = _obj([[10, 20]], [0], 2, 1, cache=123)
    run(obj, {"count70": 2})
    assert obj["cache"] == 30

def test_missing_field_guards():
    try:
        run({"groups": []}, _arg2())
        raise AssertionError("expected missing-field guard")
    except ValueError:
        pass


def test_packet_records_are_semantic_only():
    with open(os.path.join(PACKET, "records.json")) as f:
        records = json.load(f)
    assert records["windows"]["main"]["address"] == "0x5f6c750"
    assert records["windows"]["helper"]["address"] == "0x5f6b720"
    assert records["windows"]["leaf"]["address"] == "0x5f6c740"
    assert "instructions" not in records
    assert records["census"]["main"]["direct_calls"] == []
    assert records["census"]["main"]["tail_jumps"] == ["0x5f7e6de"]
    assert records["census"]["leaf"]["direct_calls"] == [
        "0x5d52c06", "0x5dc1201", "0x5dc1ef0", "0x5dc2114", "0x5f6c88e",
        "0x5f7e739", "0x5f7e764", "0x5f7e78c", "0x5f7e7a0", "0x5f7e9ad",
        "0x5f7eb12",
    ]


def _refused(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected exact-field guard")


def test_exact_fields_refuse_bool_and_float():
    # Stored fields are exact integers: bool must not alias 1/0 in
    # the byte/dword/qword masks, and float must refuse with
    # ValueError instead of crashing in the masking.
    obj = _obj([[5]], [0], 3, 0, cache=123, flag=True)
    _refused(lambda: run(obj, _arg2()))
    assert obj["cache"] == 123  # refused before the cache reset
    _refused(lambda: helper(_obj([], [], 5, 0, flag=1.0)))
    _refused(lambda: helper(_obj([], [], True, 0)))  # count
    _refused(lambda: run(_obj([[10, 20]], [0], 2, True), _arg2()))
    _refused(lambda: run(_obj([[10, 20]], [0], 2, 1),
                         _arg2(count70=True)))
    # Group element +0x10 values, checked before entering the sum.
    obj = _obj([[True]], [0], 2, 1)
    _refused(lambda: run(obj, _arg2()))
    assert obj["cache"] == 0  # refused before the baseline store
    _refused(lambda: run(_obj([[1.0]], [0], 2, 1), _arg2()))
    # Threshold, on the arm of the arg2 gate that reads it.
    _refused(lambda: run(_obj([[4], [6]], [9, 100], 3, 0),
                         _arg2(count70=5, threshold=True)))
    # Index qword the loop actually probes, and bool levels.
    _refused(lambda: run(_obj([[10, 20], [5]], [True, 3], 4, 0),
                         _arg2()))
    _refused(lambda: index_leaf(_obj([], [11, 22], 0, 0), True))
    _refused(lambda: group_sum(_obj([[1], [2]], [], 0, 0), True))
    # Conversion operands: bool is not a qword or a double.
    _refused(lambda: unsigned_to_double(True))
    _refused(lambda: double_to_unsigned_bits(True))
    _refused(lambda: double_to_unsigned_bits("1"))
    # Unread arms stay unread: a set flag never reads count, the
    # threshold is untouched when the arg2 gate does not fire, and
    # an index entry past the loop's return is never probed.
    assert helper(_obj([], [], True, 0, flag=1)) == 0
    obj = _obj([[10, 20]], [0], 2, 1, cache=123)
    run(obj, _arg2(count70=2, threshold=True))
    assert obj["cache"] == 30
    obj = _obj([[10, 20]], [True], 2, 1)
    run(obj, _arg2())
    assert obj["cache"] == 30

def test_state_and_arrays_are_exact_shapes():
    # Groups/index are lists of qwords and state is a plain dict:
    # bytes/dict arrays spell values by byte/key, and a non-dict
    # state crashes the field reads raw.
    for fn in (lambda: group_sum(_obj([b"\x05\x07"], [0], 2, 0), 0),
               lambda: group_sum(_obj([{5: 1, 7: 1}], [0], 2, 0), 0),
               lambda: index_leaf(_obj([[1]], b"\x05", 2, 0), 0),
               lambda: index_leaf(_obj([[1]], {0: 5}, 2, 0), 0),
               lambda: helper(["flag"]),
               lambda: helper(None),
               lambda: run(_obj({0: [5]}, [0], 2, 0), _arg2())):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact state shape accepted")
    # A set flag still returns before groups/index are read.
    obj = _obj("not-groups", "not-index", 2, 0, cache=9, flag=1)
    run(obj, _arg2())
    assert obj["cache"] == 0


def test_double_operand_refuses_numeric_subclasses():
    class EvilFloat(float):
        def __ge__(self, other):
            return True

    try:
        double_to_unsigned_bits(EvilFloat(1.5))
    except ValueError:
        pass
    else:
        raise AssertionError("float subclass operand accepted")
    assert double_to_unsigned_bits(1.5) == 1


def test_respelled_field_keys_refuse_and_unread_arms_stay_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    def refused(fn, what):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(what)
    for name in ("flag", "groups", "count", "level0", "cache"):
        obj = respell(_obj([[10, 20]], [0], 2, 1, cache=123), name)
        refused(lambda obj=obj: run(obj, _arg2()),
                "respelled %s accepted" % name)
    obj = respell(_obj([[10, 20], [5]], [100, 3], 4, 0), "index")
    refused(lambda: run(obj, _arg2()), "respelled index accepted")
    refused(lambda: helper(respell(_obj([], [], 5, 0), "count")),
            "respelled helper count accepted")
    # The flag-set cache store refuses a respelled cache key and
    # leaves its value untouched; other fields stay unread there.
    obj = respell(_obj([[5]], [0], 3, 0, cache=123, flag=1), "cache")
    refused(lambda: run(obj, _arg2()), "respelled cache store accepted")
    assert obj["cache"] == 123
    obj = respell(_obj([[5]], [0], 3, 0, cache=123, flag=1), "groups")
    run(obj, _arg2())
    assert obj["cache"] == 0
    # arg2 fields: count70 always read, threshold only on its arm.
    refused(lambda: run(_obj([[10]], [0], 2, 1),
                        respell(_arg2(), "count70")),
            "respelled count70 accepted")
    refused(lambda: run(_obj([[4]], [0], 2, 1),
                        respell(_arg2(count70=5, threshold=10),
                                "threshold")),
            "respelled threshold accepted")
    obj = _obj([[10, 20]], [0], 2, 1)
    run(obj, respell(_arg2(count70=0, threshold=10), "threshold"))
    assert obj["cache"] == 30


def test_pinned_constants_refused_0815():
    # TWO63 rebound halved the conversion bias and the cvttsd2si
    # indefinite value; MASK32 rebound sign-extended counts/levels from
    # the wrong width; MASK64 rebound wrapped group sums and the cache
    # early; any name deleted crashed raw. The names could be rebound or
    # deleted unchecked.
    import double_accumulation_115 as mod
    names = ('MASK64', 'MASK32', 'TWO63')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.double_to_unsigned_bits(1.0)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.TWO63 = 1 << 62
        try:
            refused()
        finally:
            mod.TWO63 = saved['TWO63']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK64 == 0xffffffffffffffff
    assert mod.MASK32 == 0xffffffff
    assert mod.TWO63 == 0x8000000000000000
    assert mod.double_to_unsigned_bits(1.0) == 1


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print("ok:", t.__name__)
    print("%d tests passed" % len(tests))


if __name__ == "__main__":
    main()
