"""Tests for tools/qword_insert_grow_115.py (RE-001, node #115).

Runs under plain python3 via the __main__ runner below because pytest
is not installed on this VM. Run from the clone root:
  python3 tests/test_qword_insert_grow_115.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from qword_insert_grow_115 import (  # noqa: E402
    LengthError, QwordInsertGrowError,
    allocation_bytes, append_group_element, insert_grow,
    new_capacity_for_size)

CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        raise AssertionError("failed: " + name)


def test_empty_insert():
    elems, cap, freed = insert_grow([], 0, 0x1122334455667788)
    check("empty -> single element", elems == [0x1122334455667788])
    check("empty -> capacity 1", cap == 1)
    check("empty null begin -> no free", freed is False)
    check("empty alloc bytes 8", allocation_bytes(cap) == 8)


def test_empty_allocated_begin_freed():
    _, _, freed = insert_grow([], 0, 7, old_begin_null=False)
    check("empty allocated begin -> freed", freed is True)


def test_append_middle_front():
    elems, cap, freed = insert_grow([10, 20, 30], 3, 40)
    check("append contents", elems == [10, 20, 30, 40])
    check("append capacity 6", cap == 6)
    check("nonempty -> old buffer freed", freed is True)
    elems, cap, _ = insert_grow([10, 20, 30, 40], 1, 99)
    check("middle contents", elems == [10, 99, 20, 30, 40])
    check("middle capacity 8", cap == 8)
    elems, cap, _ = insert_grow([10, 20], 0, 5)
    check("front contents", elems == [5, 10, 20])
    check("front capacity 4", cap == 4)


def test_capacity_arithmetic():
    check("cap size 0 -> 1", new_capacity_for_size(0) == 1)
    check("cap size 1 -> 2", new_capacity_for_size(1) == 2)
    check("cap size 3 -> 6", new_capacity_for_size(3) == 6)
    check("cap size 2**59-1 -> 2**60-2",
          new_capacity_for_size(2 ** 59 - 1) == 2 ** 60 - 2)
    check("cap size 2**59 -> maximum (capped)",
          new_capacity_for_size(2 ** 59) == 0x0FFFFFFFFFFFFFFF)
    check("cap size 2**63 -> maximum (wrap arm, same result)",
          new_capacity_for_size(2 ** 63) == 0x0FFFFFFFFFFFFFFF)
    try:
        new_capacity_for_size(0x0FFFFFFFFFFFFFFF)
        check("maximum size raises LengthError", False)
    except LengthError:
        check("maximum size raises LengthError", True)


def test_qword_truncation_and_guards():
    elems, _, _ = insert_grow([1], 1, 2 ** 64 + 5)
    check("value truncated to one qword", elems == [1, 5])
    for bad in (-1, 2):
        try:
            insert_grow([1], bad, 0)
            check("out-of-range index %d raises" % bad, False)
        except QwordInsertGrowError:
            check("out-of-range index %d raises" % bad, True)


def test_packet_census():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(
        root, "research", "work-items", "RE-001-qword-insert-grow-115",
        "records.json")
    rec = json.load(open(path))
    calls = rec["census"]["grow"]["direct_calls"]
    check("census has 26 direct calls", len(calls) == 26)
    check("census includes append call site 0x5f780ad",
          "0x5f780ad" in calls)
    check("census includes site 0x5d9f0c0", "0x5d9f0c0" in calls)
    check("no tail jumps", rec["census"]["grow"]["tail_jumps"] == [])
    check("no stored qwords",
          rec["census"]["grow"]["qword_file_offsets"] == [])
    check("window start", rec["windows"]["grow"]["start"] == "0x5d9ee20")
    check("capacity rule empty -> 1",
          "1 element" in rec["capacity_rule"]["empty_container"])


def test_group_append_caller():
    groups = [[10, 20], [30]]
    caps = [4, 1]
    refs = {}
    arm, cap = append_group_element(groups, caps, 0, 99, refs)
    check("caller inplace arm", arm == "inplace")
    check("caller inplace contents", groups[0] == [10, 20, 99])
    check("caller inplace capacity unchanged", cap == 4)
    check("caller inplace refcount bump", refs[99] == 1)
    arm, cap = append_group_element(groups, caps, 1, 77, refs)
    check("caller grow arm", arm == "grow")
    check("caller grow contents", groups[1] == [30, 77])
    check("caller grow capacity 2", cap == 2)
    check("caller grow refcount bump", refs[77] == 1)
    arm, cap = append_group_element(groups, caps, 1, 77, refs)
    check("caller second append grows again (capacity 2 full)", arm == "grow")
    check("caller second grow contents", groups[1] == [30, 77, 77])
    check("caller second grow capacity 4", cap == 4)
    check("caller refcount bumps on both arms", refs[77] == 2)
    groups = [[]]
    caps = [0]
    refs = {}
    arm, cap = append_group_element(groups, caps, 0, 5, refs)
    check("caller empty group grow arm", arm == "grow")
    check("caller empty group contents", groups[0] == [5])
    check("caller empty group capacity 1", cap == 1)
    try:
        append_group_element(groups, caps, 3, 1, refs)
        check("caller bad group index raises", False)
    except QwordInsertGrowError:
        check("caller bad group index raises", True)
    # 0x5f78065 movslq %esi,%rsi reads the index as a signed dword.
    for wide, low in ((1 << 32, 0), ((5 << 32) + 1, 1),
                      (-(1 << 32) + 1, 1)):
        groups, caps, refs = [[10], [20]], [2, 2], {}
        arm, _ = append_group_element(groups, caps, wide, 7, refs)
        want = [[10], [20]]
        want[low].append(7)
        check("caller index %#x reads as a dword" % wide,
              arm == "inplace" and groups == want and refs == {7: 1})
    for bad in (-1, (1 << 32) - 1, 1 << 31, (1 << 32) + 2):
        groups, refs = [[10], [20]], {}
        try:
            append_group_element(groups, [2, 2], bad, 7, refs)
            check("caller index %#x refused" % bad, False)
        except QwordInsertGrowError:
            check("caller index %#x refused" % bad,
                  groups == [[10], [20]] and refs == {})
    rec_caps = None
    import json as _json
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rec = _json.load(open(os.path.join(
        root, "research", "work-items", "RE-001-qword-insert-grow-115",
        "records.json")))
    check("caller census 3 direct calls",
          len(rec["census"]["caller"]["direct_calls"]) == 3)
    check("caller census 1 tail jump",
          rec["census"]["caller"]["tail_jumps"] == ["0x5f45dcd"])
    check("caller window start",
          rec["windows"]["caller"]["start"] == "0x5f78060")


def main():
    test_empty_insert()
    test_empty_allocated_begin_freed()
    test_append_middle_front()
    test_capacity_arithmetic()
    test_qword_truncation_and_guards()
    test_packet_census()
    test_group_append_caller()
    test_native_width_exactness()
    test_group_refcount_is_a_dword()
    test_container_shapes()
    test_size_read_at_qword_width()
    test_group_capacity_bounds()
    test_group_refcount_keys_are_value_pointers()
    print("%d checks passed" % len(CHECKS))


def test_size_read_at_qword_width():
    # Size is the qword (end - begin) >> 3 value: wide spellings
    # wrap and negative spellings are two's-complement qwords.
    check("wide-zero size -> capacity 1",
          new_capacity_for_size(1 << 64) == 1)
    check("wide size wraps", new_capacity_for_size((1 << 64) + 3) == 6)
    check("negative zero size -> capacity 1",
          new_capacity_for_size(-(1 << 64)) == 1)
    check("size -1 is qword max -> maximum capacity",
          new_capacity_for_size(-1) == 0x0FFFFFFFFFFFFFFF)
    for wide_max in ((1 << 64) + 0x0FFFFFFFFFFFFFFF,
                     0x0FFFFFFFFFFFFFFF - (1 << 64)):
        try:
            new_capacity_for_size(wide_max)
            check("wide maximum size raises LengthError", False)
        except LengthError:
            check("wide maximum size raises LengthError", True)



def test_native_width_exactness():
    # Bool size/value/element/capacity must not alias 1.
    for fn in (lambda: new_capacity_for_size(True),
               lambda: insert_grow([], 0, True),
               lambda: insert_grow([True], 0, 7),
               lambda: allocation_bytes(True)):
        try:
            fn()
        except QwordInsertGrowError:
            pass
        else:
            raise AssertionError("bool operand not refused")
    # Copied elements are qword loads: wide spellings wrap.
    new, cap, freed = insert_grow([(1 << 64) + 5], 1, (1 << 64) + 6)
    check("copied/inserted qwords masked", new == [5, 6])
    # Allocation byte count wraps at qword width.
    check("allocation bytes wrap", allocation_bytes(1 << 61) == 0)
    # Wide-zero capacity takes the grow arm; refcount key is masked.
    groups, capacities, refcounts = [[]], [1 << 64], {}
    arm, cap = append_group_element(groups, capacities, 0,
                                    (1 << 64) + 9, refcounts)
    check("wide-zero capacity grows", arm == "grow" and groups == [[9]])
    check("refcount key masked", refcounts == {9: 1})
    # Inplace arm validates stored elements too: a bool
    # element refuses with spare capacity, group unchanged.
    groups = [[True]]
    try:
        append_group_element(groups, [5], 0, 7, {})
        raise AssertionError("bool stored element not refused")
    except QwordInsertGrowError:
        pass
    check("inplace bool element group unchanged", groups == [[True]])
    # A malformed refcount entry refuses before the append
    # half-applies, on the inplace and the grow arm alike.
    for caps in ([5], [1]):
        groups = [[10]]
        capacities = list(caps)
        try:
            append_group_element(groups, capacities, 0, 7, {7: "x"})
            raise AssertionError("bad refcount accepted")
        except QwordInsertGrowError:
            pass
        check("bad refcount group unchanged", groups == [[10]])
        check("bad refcount capacity unchanged", capacities == caps)


def test_group_refcount_is_a_dword():
    # 83 /0 without REX.W on both arms: a 32-bit add to value+0xb0.
    with open(os.path.join(os.path.dirname(__file__), "..", "research/work-items/RE-001-qword-insert-grow-115/excerpts/caller.txt")) as f:
        lines = f.read().splitlines()
    for site in ("5f78098", "5f780b2"):
        line = next(l for l in lines if l.strip().startswith(site))
        check("addl at " + site, "83 83 b0 00 00 00 01" in line
              and "addl" in line and "48 83 83" not in line)
    for capacity, arm in ((5, "inplace"), (1, "grow")):
        refs = {7: 0xFFFFFFFF}
        got, _ = append_group_element([[10]], [capacity], 0, 7, refs)
        check("dword wrap arm", got == arm)
        check("dword refcount wraps to 0", refs == {7: 0})
        refs = {7: 0x7FFFFFFF}
        append_group_element([[10]], [capacity], 0, 7, refs)
        check("dword sign boundary", refs == {7: 0x80000000})



def test_container_shapes():
    # A bytes/dict ``elements`` is copied as byte values/keys and
    # a dict ``groups`` read by integer key; none is the element
    # list / entry array the helper walks. Refused before any
    # mutation, and the empty-container free arm needs a bool.
    for fn in (lambda: insert_grow(b"\x0a\x14", 2, 30),
               lambda: insert_grow({0: 10, 1: 20}, 2, 30),
               lambda: insert_grow([], 0, 7, old_begin_null=1),
               lambda: append_group_element(
                   {0: [10]}, [5], 0, 7, {}),
               lambda: append_group_element(
                   [[10]], {0: 5}, 0, 7, {}),
               lambda: append_group_element(
                   [b"\x0a"], [5], 0, 7, {}),
               lambda: append_group_element(
                   [[10]], [5], 0, 7, [0] * 8)):
        try:
            fn()
        except QwordInsertGrowError:
            pass
        else:
            raise AssertionError("container shape not refused")
    check("exact shapes still insert",
          insert_grow([10, 20], 2, 30) == ([10, 20, 30], 4, True))



def test_group_capacity_bounds():
    # Capacity is (capacity_end - begin) >> 3 over at most
    # 0x7ffffffffffffff8 bytes: it cannot exceed MAX_ELEMENTS, and
    # end never passes capacity end, so it cannot be below size.
    # Refused before any mutation; genuine bounds still append.
    for groups, caps in (([[10, 20]], [1]),
                         ([[10]], [1 << 60]),
                         ([[10]], [-1]),
                         ([[10]], [0x0FFFFFFFFFFFFFFF + 1])):
        refs = {}
        try:
            append_group_element(groups, caps, 0, 99, refs)
        except QwordInsertGrowError:
            pass
        else:
            raise AssertionError("out-of-bounds capacity accepted")
        check("bad capacity group unchanged",
              groups in ([[10, 20]], [[10]]))
        check("bad capacity refcount unchanged", refs == {})
    groups, caps, refs = [[10]], [0x0FFFFFFFFFFFFFFF], {}
    arm, cap = append_group_element(groups, caps, 0, 99, refs)
    check("maximum capacity inplace",
          arm == "inplace" and cap == 0x0FFFFFFFFFFFFFFF
          and groups == [[10, 99]])
    groups, caps, refs = [[10, 20]], [2], {}
    arm, cap = append_group_element(groups, caps, 0, 99, refs)
    check("full capacity grows", arm == "grow" and cap == 4
          and groups == [[10, 20, 99]])


def test_group_refcount_keys_are_value_pointers():
    # Refcount keys are the value pointers (one +0xb0 counter per
    # object), read at qword width: bool/float keys hash-alias a
    # pointer but are no pointer, wide/negative spellings name
    # the same object as their masked qword, and two keys
    # masking to one pointer would split its counter.
    for bad_key in (True, 1.0, "9"):
        groups, refs = [[]], {bad_key: 41}
        try:
            append_group_element(groups, [4], 0, 1, refs)
            raise AssertionError("alias refcount key accepted")
        except QwordInsertGrowError:
            pass
        check("alias key group unchanged", groups == [[]])
        check("alias key counter unchanged", refs == {bad_key: 41})
    refs = {(1 << 64) + 9: 7}
    arm, _ = append_group_element([[]], [4], 0, 9, refs)
    check("wide key counter incremented", arm == "inplace" and refs == {9: 8})
    refs = {-1: 7}
    append_group_element([[]], [4], 0, (1 << 64) - 1, refs)
    check("negative key counter incremented",
          refs == {(1 << 64) - 1: 8})
    refs = {8: (1 << 64) + 3, 9: 7}
    append_group_element([[]], [4], 0, 9, refs)
    check("other counters preserved", refs == {8: (1 << 64) + 3, 9: 8})
    groups, refs = [[]], {9: 3, (1 << 64) + 9: 7}
    try:
        append_group_element(groups, [4], 0, 9, refs)
        raise AssertionError("duplicate masked key accepted")
    except QwordInsertGrowError:
        pass
    check("duplicate key group unchanged", groups == [[]])
    check("duplicate key counters unchanged",
          refs == {9: 3, (1 << 64) + 9: 7})
    refs = {(1 << 64) + 9: 7}
    arm, _ = append_group_element([[10]], [1], 0, 9, refs)
    check("wide key grow arm", arm == "grow" and refs == {9: 8})



import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # MAX_ELEMENTS rebound to 10 capped growth at 10 instead of
    # doubling; DWORD_MASK deleted was never read by the capacity rule.
    import qword_insert_grow_115 as mod
    names = ('MAX_ELEMENTS', 'QWORD_MASK', 'DWORD_MASK',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.new_capacity_for_size(3)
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
        mod.MAX_ELEMENTS = 10
        try:
            refused()
        finally:
            mod.MAX_ELEMENTS = saved['MAX_ELEMENTS']
        del mod.DWORD_MASK
        try:
            refused()
        finally:
            mod.DWORD_MASK = saved['DWORD_MASK']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.new_capacity_for_size(0) == 1
    assert mod.new_capacity_for_size(3) == 6
    assert mod.new_capacity_for_size(6) == 12
    assert mod.insert_grow([10, 20, 30], 3, 40) == (
        [10, 20, 30, 40], 6, True)
    assert mod.allocation_bytes(6) == 48



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()

if __name__ == "__main__":
    main()
