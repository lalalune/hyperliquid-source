"""Tests for the node #115 filter pass model (tools/filter_pass_115.py).

Run from the clone root with plain python3 (pytest is not installed on
this VM, so the file carries its own __main__ runner):
  python3 tests/test_filter_pass_115.py

The predicate is an oracle stub in every test: the model takes the
predicate's decision as an input, exactly as the native loop consults
the later-group predicate 0x5f6d600, whose own semantics are pinned by
the RE-001 later-group predicate item, not by this one.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from filter_pass_115 import (  # noqa: E402
    Element, LengthError_, PassObject, filter_pass)

PACKET = os.path.join(
    os.path.dirname(__file__), "..", "research", "work-items",
    "RE-001-filter-pass-115", "records.json")


def _obj(cursor, inline, heap, elements):
    return PassObject(cursor, inline, heap, elements)


def _elements(base, values):
    out = {}
    for idx, val in enumerate(values):
        out[(base, idx)] = Element(val, 0x100 + idx, 0x200 + idx,
                                   0x300 + idx, 0x400 + idx)
    return out


def test_empty_total_calls_nothing():
    seen = []
    obj = _obj(0, [(0, "b")] * 8, [], {})
    filter_pass(obj, lambda o, rsi, rdx, i, r8: seen.append((i, r8)) or True)
    assert seen == []
    assert obj.scan_records == []


def test_zero_limit_calls_nothing():
    seen = []
    obj = _obj(1, [(0, "b")] + [(0, "x")] * 7, [], {})
    filter_pass(obj, lambda o, rsi, rdx, i, r8: seen.append((i, r8)) or True)
    assert seen == []
    assert obj.scan_records == []


def test_group0_mixed_and_r8_sequence():
    seen = []
    obj = _obj(1, [(3, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", [10, 20, 30]))

    def pred(o, rsi, rdx, i, r8):
        seen.append((i, r8))
        return r8 != 1  # skip elements 0 and 2, append element 1

    filter_pass(obj, pred)
    assert seen == [(0, 0), (0, 1), (0, 2)]
    assert obj.scan_records == [(0, 20)]


def test_nonzero_group_r8_always_minus_one():
    seen = []
    obj = _obj(2, [(0, "g0"), (2, "g1")] + [(0, "x")] * 6, [],
               _elements("g1", [7, 8]))

    def pred(o, rsi, rdx, i, r8):
        seen.append((i, r8))
        return False

    filter_pass(obj, pred)
    assert seen == [(1, -1), (1, -1)]
    assert obj.scan_records == [(1, 7), (1, 8)]


def test_cursor_bounds_the_groups():
    # cursor 5 with no heap: only groups 0..4 run, even though inline
    # slots 5..7 hold limits; the native total is cursor + heap count.
    seen = []
    obj = _obj(5, [(1, "a"), (1, "b"), (1, "c"), (1, "d"), (1, "e"),
                   (9, "f"), (9, "g"), (9, "h")],
               [], _elements("a", [1]) | _elements("b", [2])
               | _elements("c", [3]) | _elements("d", [4])
               | _elements("e", [5]))

    def pred(o, rsi, rdx, i, r8):
        seen.append(i)
        return False

    filter_pass(obj, pred)
    assert seen == [0, 1, 2, 3, 4]
    assert obj.scan_records == [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]


def test_heap_group_slot():
    seen = []
    obj = _obj(8, [(0, "x")] * 8, [(1, "h0")], _elements("h0", [42]))

    def pred(o, rsi, rdx, i, r8):
        seen.append((i, r8))
        return False

    filter_pass(obj, pred)
    assert seen == [(8, -1)]
    assert obj.scan_records == [(8, 42)]


def test_struct_fields_and_wrap():
    got = []
    el = Element(99, 0x100, 0, 0x300, 8)
    obj = _obj(1, [(1, "g0")] + [(0, "x")] * 7, [], {("g0", 0): el})

    def pred(o, rsi, rdx, i, r8):
        got.append((rsi, rdx))
        return True

    filter_pass(obj, pred)
    # rsi = (f30, f38 - 8 wrapping); rdx = (f40, f48 - 8 wrapping).
    assert got == [((0x100, (1 << 64) - 8), (0x300, 0))]


def test_scan_inline_then_heap_growth():
    obj = _obj(1, [(10, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", list(range(100, 110))))
    filter_pass(obj, lambda o, rsi, rdx, i, r8: False)
    assert obj.scan_inline == [(0, v) for v in range(100, 108)]
    assert obj.scan_heap == [(0, 108), (0, 109)]
    assert obj.scan_heap_capacity == 2
    assert obj.scan_records == [(0, v) for v in range(100, 110)]


def test_heap_growth_capacities():
    obj = _obj(1, [(20, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", list(range(20))))
    filter_pass(obj, lambda o, rsi, rdx, i, r8: False)
    assert len(obj.scan_inline) == 8
    assert len(obj.scan_heap) == 12
    assert obj.scan_heap_capacity == 16
    assert obj.scan_records == [(0, v) for v in range(20)]


def test_r12_resets_per_group():
    seen = []
    obj = _obj(2, [(2, "g0"), (2, "g1")] + [(0, "x")] * 6, [],
               _elements("g0", [1, 2]) | _elements("g1", [3, 4]))

    def pred(o, rsi, rdx, i, r8):
        seen.append((i, r8))
        return True

    filter_pass(obj, pred)
    assert seen == [(0, 0), (0, 1), (1, -1), (1, -1)]


def test_missing_element_guard():
    obj = _obj(1, [(2, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", [1]))
    try:
        filter_pass(obj, lambda o, rsi, rdx, i, r8: True)
    except ValueError:
        return
    raise AssertionError("expected ValueError for a missing element")


def test_grow_at_maximum_raises():
    # Exercise the maximum arm directly: with the module maximum
    # patched to 0, an empty heap already sits at the maximum, so
    # growing must raise instead of allocating.
    import filter_pass_115 as m
    from filter_pass_115 import _grow_scan_heap
    obj = _obj(0, [(0, "x")] * 8, [], {})
    old = m.MAX_RECORDS
    try:
        m.MAX_RECORDS = 0
        try:
            _grow_scan_heap(obj)
        except LengthError_:
            return
        raise AssertionError("expected LengthError_ at the maximum")
    finally:
        m.MAX_RECORDS = old


def test_limit_and_element_fields_read_at_qword_width():
    # The slot limit is the slot's first qword and the element fields
    # are raw qwords, so values at or past 2**64 (or negative) read
    # back at 64-bit width, not as unbounded Python ints.
    seen = []
    obj = _obj(1, [(1 << 64, "g0")] + [(0, "x")] * 7, [], {})
    filter_pass(obj, lambda o, rsi, rdx, i, r8: seen.append(i) or False)
    assert seen == []  # limit qword is 0: no element is consulted
    assert obj.scan_records == []

    got = []
    el = Element((1 << 64) + 5, (1 << 64) + 0x100, 0, -1, 8)
    obj = _obj(1, [((1 << 64) + 1, "g0")] + [(0, "x")] * 7, [],
               {("g0", 0): el})

    def pred(o, rsi, rdx, i, r8):
        got.append((rsi, rdx))
        return False

    filter_pass(obj, pred)
    # Limit qword is 1, so exactly one element runs; f30/f40 reach
    # the predicate at qword width and f28 is appended at qword width.
    assert got == [((0x100, (1 << 64) - 8), ((1 << 64) - 1, 0))]
    assert obj.scan_records == [(0, 5)]


def test_packet_records_match_census():
    records = json.load(open(PACKET))
    assert records["windows"]["pass"]["start"] == "0x5f6d700"
    assert records["windows"]["pass"]["stop"] == "0x5f6da47"
    assert records["census"]["pass"]["direct_calls"] == ["0x5f88533"]
    assert records["census"]["pass"]["tail_jumps"] == []
    assert records["census"]["predicate"]["direct_calls"] == [
        "0x5da51be", "0x5f6d7e1"]



def test_deleted_fields_refused_before_appending():
    obj = _obj(1, [(1, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", [5]))
    del obj.cursor
    try:
        filter_pass(obj, lambda o, rsi, rdx, i, r8: False)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted cursor accepted")
    assert obj.scan_inline == [] and obj.scan_heap == []
    el = Element(5, 1, 2, 3, 4)
    del el.f30
    obj = _obj(1, [(1, "g0")] + [(0, "x")] * 7, [], {("g0", 0): el})
    try:
        filter_pass(obj, lambda o, rsi, rdx, i, r8: False)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted element field accepted")
    assert obj.scan_records == []
    obj = _obj(1, [(1, "g0")] + [(0, "x")] * 7, [],
               _elements("g0", [5]))
    filter_pass(obj, lambda o, rsi, rdx, i, r8: False)
    assert obj.scan_records == [(0, 5)]


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


def main():
    failed = []
    for test in TESTS:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - report and continue
            failed.append((test.__name__, exc))
    if failed:
        for name, exc in failed:
            print("FAIL %s: %r" % (name, exc))
        return 1
    print("%d model checks pass" % len(TESTS))
    return 0



def test_cursor_base_and_mutated_fields_at_qword_width():
    seen = []
    obj = _obj((1 << 64) + 1, [(1, 0x1000)] + [(0, "x")] * 7, [],
               {(0x1000, 0): Element(5, 1, 2, 3, 4)})
    filter_pass(obj, lambda o, rsi, rdx, i, r8: seen.append(i) or False)
    assert seen == [0] and obj.scan_records == [(0, 5)]
    # Wide element base matches the masked key.
    obj = _obj(1, [(1, (1 << 64) + 0x1000)] + [(0, "x")] * 7, [],
               {(0x1000, 0): Element(6, 1, 2, 3, 4)})
    filter_pass(obj, lambda *a: False)
    assert obj.scan_records == [(0, 6)]
    # Bool cursor / mutated bool element field: no consultation.
    for make in (lambda: _obj(True, [(1, "g")] + [(0, "x")] * 7, [], {}),
                 None):
        if make is None:
            el = Element(5, 1, 2, 3, 4)
            el.f30 = True
            obj = _obj(1, [(1, "g")] + [(0, "x")] * 7, [], {("g", 0): el})
        else:
            obj = make()
        seen = []
        try:
            filter_pass(obj, lambda *a: seen.append(1) or False)
            raise AssertionError("malformed field did not raise")
        except ValueError:
            pass
        assert seen == [] and obj.scan_records == []



def test_int_subclass_qwords_rejected():
    class Evil(int):
        def __and__(self, other):
            return 0xDEAD
    # Element fields / cursor / limit go through _wrap64.
    for make in (lambda: Element(Evil(5), 1, 2, 3, 4),
                 lambda: filter_pass(
                     _obj(Evil(1), [(1, "g")] + [(0, "x")] * 7, [], {}),
                     lambda *a: False),
                 lambda: filter_pass(
                     _obj(1, [(Evil(1), "g")] + [(0, "x")] * 7, [], {}),
                     lambda *a: False)):
        try:
            make()
            raise AssertionError("int subclass qword did not raise")
        except ValueError:
            pass
    # A subclass element base is not masked via its lying __and__;
    # it stays an unmasked key, so the masked-key element is missing.
    obj = _obj(1, [(1, Evil(0x1000))] + [(0, "x")] * 7, [],
               {(0xDEAD, 0): Element(7, 1, 2, 3, 4)})
    try:
        filter_pass(obj, lambda *a: False)
        raise AssertionError("subclass base matched masked key")
    except ValueError:
        pass
    assert obj.scan_records == []
    # Exact ints still mask at qword width.
    assert Element((1 << 64) + 5, 1, 2, 3, 4).f28 == 5

def test_exact_obj_containers_and_element():
    class Swallow(list):
        def append(self, record):
            pass

    class LieDict(dict):
        def get(self, key, default=None):
            return Element(99, 1, 2, 3, 4)

    class LieList(list):
        def __getitem__(self, index):
            return (1, "g")

    class Duck(object):
        f28, f30, f38, f40, f48 = 7, 1, 2, 3, 4

    class SubObject(PassObject):
        pass

    def fresh(cls=PassObject):
        return cls(1, [(1, "g")] + [(0, "x")] * 7, [],
                   {("g", 0): Element(5, 1, 2, 3, 4)})

    cases = []
    obj = fresh()
    obj.scan_inline = Swallow()
    cases.append(obj)
    obj = fresh()
    obj.elements = LieDict()
    cases.append(obj)
    obj = fresh()
    obj.inline_slots = LieList([(0, "x")] * 8)
    cases.append(obj)
    obj = fresh()
    obj.elements = {("g", 0): Duck()}
    cases.append(obj)
    cases.append(fresh(SubObject))
    for obj in cases:
        seen = []
        try:
            filter_pass(obj, lambda *a: seen.append(1) or False)
            raise AssertionError("alias shape did not raise")
        except ValueError:
            pass
        assert seen == []
    # Non-callable predicate refuses up front, not raw TypeError.
    try:
        filter_pass(fresh(), None)
        raise AssertionError("non-callable predicate did not raise")
    except ValueError:
        pass
    # Predicate swapping in a swallowing sink mid-pass refuses.
    obj = _obj(1, [(2, "g")] + [(0, "x")] * 7, [],
               _elements("g", [5, 6]))

    def swap(o, rsi, rdx, i, r8):
        o.scan_inline = Swallow()
        return False

    try:
        filter_pass(obj, swap)
        raise AssertionError("swapped scan sink did not raise")
    except ValueError:
        pass
    # Exact shapes still pass normally.
    obj = fresh()
    filter_pass(obj, lambda *a: False)
    assert obj.scan_records == [(0, 5)]


def test_inline_scan_threshold_and_slot_reloads():
    # 1. 0x5f6d820..0x5f6d82b compares only obj+0xd30 (len(scan_inline))
    #    against 7, ignoring scan_heap entries. With 7 inline records and
    #    1 pre-existing heap record (scan_count == 8), the next append must
    #    still fill inline slot 7 rather than going to scan_heap.
    obj = _obj(1, [(2, "g0")] + [(0, "x")] * 7, [], _elements("g0", [11, 22]))
    obj.scan_inline = [(9, k) for k in range(7)]
    obj.scan_heap = [(9, 999)]
    obj.scan_heap_capacity = 1
    filter_pass(obj, lambda *a: False)
    assert len(obj.scan_inline) == 8
    assert obj.scan_inline[7] == (0, 11)
    assert obj.scan_heap == [(9, 999), (0, 22)]

    # 2. 0x5f6d7f8..0x5f6d809 reloads inline_slots[i] (limit, base) on
    #    every inner iteration after the predicate call.
    seen = []
    elems = _elements("g0", [10, 20, 30]) | _elements("g0_alt", [100, 200])
    obj2 = _obj(1, [(3, "g0")] + [(0, "x")] * 7, [], elems)

    def mutate_inline_slot(o, rsi, rdx, i, r8):
        seen.append((i, r8))
        if r8 == 0:
            # Shrink limit from 3 to 2 and redirect base to "g0_alt".
            o.inline_slots[0] = (2, "g0_alt")
        return False

    filter_pass(obj2, mutate_inline_slot)
    assert seen == [(0, 0), (0, 1)]
    assert obj2.scan_records == [(0, 10), (0, 200)]

    # 3. 0x5f6d780..0x5f6d795 reloads heap_slots[i - 8] (limit, base) on
    #    every inner iteration for i > 7.
    elems3 = _elements("h0", [1, 2, 3]) | _elements("h0_alt", [50, 60])
    obj3 = _obj(8, [(0, "x")] * 8, [(3, "h0")], elems3)
    step = [0]

    def mutate_heap_slot(o, rsi, rdx, i, r8):
        if step[0] == 0:
            o.heap_slots[0] = (2, "h0_alt")
        step[0] += 1
        return False

    filter_pass(obj3, mutate_heap_slot)
    assert step[0] == 2
    assert obj3.scan_records == [(8, 1), (8, 60)]


def test_group_slot_shape_and_base_spelling_refused():
    # A group slot is an exact (limit, element_base) tuple: a
    # two-key dict slot unpacks as its keys and a list slot
    # aliases the tuple, either consulting elements under a
    # limit/base the slot array never held. A bool/float base
    # likewise hashes equal to the integer element base 1.
    def refused(obj):
        seen = []
        try:
            filter_pass(obj, lambda *a: seen.append(1) or False)
        except ValueError:
            assert seen == []
            assert obj.scan_records == []
            return
        raise AssertionError("inexact group slot accepted")

    for slot in ({1: None, "g": None}, [1, "g"], b"\x01g"):
        refused(_obj(1, [slot] + [(0, "x")] * 7, [],
                     _elements("g", [5])))
    for base in (True, 1.0):
        refused(_obj(1, [(1, base)] + [(0, "x")] * 7, [],
                     _elements(1, [5])))
    # Exact tuple slots with integer or opaque-token bases pass.
    obj = _obj(1, [(1, 1)] + [(0, "x")] * 7, [], _elements(1, [5]))
    filter_pass(obj, lambda *a: False)
    assert obj.scan_records == [(0, 5)]


if __name__ == "__main__":
    _rc = main()
    test_cursor_base_and_mutated_fields_at_qword_width()
    test_int_subclass_qwords_rejected()
    test_exact_obj_containers_and_element()
    test_inline_scan_threshold_and_slot_reloads()
    test_group_slot_shape_and_base_spelling_refused()
    sys.exit(_rc)
