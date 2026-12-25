"""Tests for the node #115 threshold store (tools/threshold_store_115.py).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (pytest is not installed on this VM).
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from threshold_store_115 import (  # noqa: E402
    SENTINEL, ThresholdStoreError, collection, make_element, make_obj,
    recompute, set_threshold,
)

PACKET = os.path.join(
    os.path.dirname(__file__), "..", "research", "work-items",
    "RE-001-threshold-store-115")


def rec(value, flag=0, first=0):
    return (first, make_element(flag, value))


def test_fast_path_store_below_min():
    obj = make_obj(f28=100, f30=90, coll_size=2,
                   coll_inline=[rec(1), rec(2)], coll_heap=[],
                   coll_heap_capacity=0)
    set_threshold(obj, 50)
    assert obj["f30"] == 50
    assert obj["f28"] == 100
    assert obj["coll_size"] == 2
    assert collection(obj) == [rec(1), rec(2)]


def test_fast_path_store_equal_to_min():
    obj = make_obj(f28=100, f30=90)
    set_threshold(obj, 100)
    assert obj["f30"] == 100
    assert obj["f28"] == 100
    assert obj["coll_size"] == 0


def test_recompute_collects_below_and_sets_min():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(5), rec(25), rec(30)],
                   scan_extra=3)
    set_threshold(obj, 20)
    assert obj["f30"] == 20
    assert collection(obj) == [rec(5)]
    assert obj["f28"] == 25


def test_recompute_uses_new_threshold_not_old():
    # With the old threshold 100, value 50 would be collected; with the
    # new threshold 20 it is a minimum candidate instead.
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(5), rec(50), rec(80)],
                   scan_extra=3)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5)]
    assert obj["f28"] == 50


def test_recompute_sentinel_when_no_candidate():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(5), rec(9)],
                   scan_extra=2)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5), rec(9)]
    assert obj["f28"] == SENTINEL


def test_zero_value_skipped():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(0), rec(7), rec(30)],
                   scan_extra=3)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(7)]
    assert obj["f28"] == 30


def test_flagged_element_skipped():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(3, flag=1), rec(40, flag=2), rec(30)],
                   scan_extra=3)
    set_threshold(obj, 20)
    assert collection(obj) == []
    assert obj["f28"] == 30


def test_value_equal_to_threshold_is_min_not_collected():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(20), rec(21)],
                   scan_extra=2)
    set_threshold(obj, 20)
    assert collection(obj) == []
    assert obj["f28"] == 20


def test_recompute_clears_previous_collection():
    obj = make_obj(f28=10, f30=100, coll_size=3,
                   coll_inline=[rec(1), rec(2), rec(3)],
                   coll_heap=[rec(4)], coll_heap_capacity=4,
                   scan_inline=[rec(9)],
                   scan_extra=1)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(9)]
    assert obj["coll_heap_capacity"] == 4  # capacity retained
    assert obj["f28"] == SENTINEL


def test_scan_inline_heap_mix():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(i) for i in (1, 2, 3, 4, 5, 6, 7, 8)],
                   scan_heap=[rec(9), rec(50)],
                   scan_extra=8)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(i) for i in range(1, 10)]
    assert obj["f28"] == 50


def test_collection_growth_past_inline():
    # 12 below-threshold records: 8 inline, then heap growth 1, 2, 4.
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(i) for i in range(1, 9)],
                   scan_heap=[rec(i) for i in range(9, 13)],
                   scan_extra=8)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(i) for i in range(1, 13)]
    assert obj["coll_heap"] == [rec(i) for i in range(9, 13)]
    assert obj["coll_heap_capacity"] == 4
    # 0x5f6c0d7..0x5f6c141: +0xdd8 is only incremented on the inline arm
    # (0x5f6c0e0/0x5f6c0fd, capping at 8); the heap arm (0x5f6c118..0x5f6c258)
    # appends to the heap vector without incrementing +0xdd8.
    assert obj["coll_size"] == 8


def test_heap_append_without_growth_when_capacity_remains():
    obj = make_obj(f28=10, f30=100, coll_heap_capacity=4,
                   scan_inline=[rec(i) for i in range(1, 9)],
                   scan_heap=[rec(9)],
                   scan_extra=8)
    # Capacity is retained across the recompute's heap clear.
    set_threshold(obj, 20)
    assert obj["coll_heap_capacity"] == 4
    assert obj["coll_heap"] == [rec(9)]


def test_unsigned_ordering():
    big = (1 << 64) - 1
    obj = make_obj(f28=big, f30=0)
    set_threshold(obj, 5)  # 2**64-1 is not < 5 unsigned: fast path
    assert obj["f28"] == big
    obj = make_obj(f28=10, f30=0,
                   scan_inline=[rec(big), rec(7)],
                   scan_extra=2)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(7)]
    # big is a minimum candidate, but the sentinel 0x00ffffffffffffff
    # is smaller than 2**64-1, so the minimum stays at the sentinel.
    assert obj["f28"] == SENTINEL


def test_missing_element_guard():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[(0, None)],
                   scan_extra=1)
    try:
        set_threshold(obj, 20)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("expected ThresholdStoreError")


def test_short_scan_array_guard():
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(1)],
                   scan_extra=3)
    try:
        set_threshold(obj, 20)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("expected ThresholdStoreError")


def test_native_width_flag_byte_and_inline_first_dword():
    # cmpb $0,0xb4(%rax) at 0x5f6c070 reads one flag byte: 0x100 is
    # zero at native width (not skipped), 0x101 is nonzero (skipped).
    # Inline append zeroes the record then copies only the first dword
    # (movl $0,(%rax) 0x5f6c0ef; mov (%r12),%edx / mov %edx,(%rax)
    # 0x5f6c104/0x5f6c108), so first=0x1_00000005 lands as 5.
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(5, flag=0x100, first=0x1_00000005),
                                rec(3, flag=0x101),
                                rec(30, flag=0x100)],
                   scan_extra=3)
    set_threshold(obj, 20)
    assert collection(obj) == [(5, make_element(0x100, 5))]
    assert obj["f28"] == 30
    # Heap append copies the full 16-byte record (movdqu 0x5f6c12b),
    # so a heap record's first qword is preserved whole.
    obj = make_obj(f28=10, f30=100,
                   scan_inline=[rec(i) for i in range(1, 9)],
                   scan_heap=[rec(9, first=0x1_00000009)],
                   scan_extra=8)
    set_threshold(obj, 20)
    assert collection(obj)[-1] == (0x1_00000009, make_element(0, 9))


def test_inline_overwrite_keeps_stale_high_dword():
    # The inline arm writes only four bytes at slot+0x0 (movl $0,(%rax)
    # at 0x5f6c0ef, mov %edx,(%rax) at 0x5f6c108), and the clear at
    # 0x5f6bfff resets only the count, so a reused slot keeps the
    # bytes at +0x4..+0x7 of its previous record.
    stale = 0xAAAAAAAA_00000001
    obj = make_obj(f28=10, f30=100, coll_size=1,
                   coll_inline=[rec(3, first=stale), rec(4, first=stale)],
                   scan_inline=[rec(5, first=0x1_00000005), rec(25)],
                   scan_extra=2)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5, first=0xAAAAAAAA_00000005)]
    # The slot past the new count is not written at all.
    assert obj["coll_inline"][1] == rec(4, first=stale)
    # A reused slot whose first qword cannot be read refuses before
    # the collection or minimum is cleared; an unreached one is unread.
    for bad in (("x", make_element(0, 3)), None):
        obj = make_obj(f28=10, f30=20, coll_size=1, coll_inline=[bad],
                       scan_inline=[rec(5)], scan_extra=1)
        try:
            recompute(obj)
        except ThresholdStoreError:
            pass
        else:
            raise AssertionError("unreadable reused slot accepted")
        assert obj["coll_size"] == 1 and obj["f28"] == 10
        obj["scan_inline"] = [rec(25)]
        recompute(obj)
        assert obj["coll_inline"] == [bad] and obj["f28"] == 25


def test_native_width_qword_counts_and_minimum():
    # +0xdd8 (collection size), +0xd30 (scan extra count) and +0xf28
    # (minimum) are qwords (layout above: unsigned 64-bit unless
    # noted), so values past 2**64 read back wrapped, like f28/f30
    # and element values already do in make_obj/make_element.
    obj = make_obj(f28=10, f30=100, coll_size=(1 << 64) + 2,
                   coll_inline=[rec(1), rec(2)],
                   scan_inline=[rec(5), rec(25)],
                   scan_extra=(1 << 64) + 2)
    assert obj["coll_size"] == 2
    assert obj["scan_extra"] == 2
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5)]
    assert obj["f28"] == 25
    # A minimum written past qword width still compares wrapped:
    # 2**64 + 10 is 10, which is below 20, so the recompute runs.
    obj = make_obj(f28=10, f30=0,
                   scan_inline=[rec(5), rec(25), rec(30)], scan_extra=3)
    obj["f28"] = (1 << 64) + 10
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5)]
    assert obj["f28"] == 25


def test_packet_files_present():
    for name in ("README.md", "records.json", "MANIFEST.sha256",
                 "verify.py", "export_excerpts.py", "census.py",
                 "frames.txt", "relocations.txt",
                 os.path.join("excerpts", "setter.txt"),
                 os.path.join("excerpts", "recompute.txt")):
        assert os.path.isfile(os.path.join(PACKET, name)), name
    records = json.load(open(os.path.join(PACKET, "records.json")))
    assert records["windows"]["setter"]["start"] == "0x5f6c270"
    assert records["windows"]["recompute"]["start"] == "0x5f6bfe0"


def test_native_width_exactness_2300():
    # Threshold/minimum/counts/element fields are exact native
    # words: bool/float spellings refuse, wide values wrap.
    obj = make_obj(f28=100, f30=0)
    for bad in (True, 1.0, "5", None):
        try:
            set_threshold(obj, bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted {bad!r}")
        assert obj["f30"] == 0
    obj = make_obj(f28=100, f30=7)
    obj["f28"] = True
    try:
        set_threshold(obj, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted bool minimum")
    assert obj["f30"] == 7
    # A malformed scanned element refuses before the collection or
    # minimum is cleared; a skipped record's first qword is unread.
    obj = make_obj(f28=50, f30=10, coll_size=1,
                   coll_inline=[(1, make_element(0, 3))],
                   scan_inline=[("unread", {"flag": 1, "value": 3}),
                                (0, {"flag": 0, "value": True})],
                   scan_extra=2)
    try:
        recompute(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted bool element value")
    assert obj["coll_size"] == 1 and obj["f28"] == 50
    obj = make_obj(f28=50, f30=10,
                   scan_inline=[("unread", {"flag": 0x100, "value": 30})],
                   scan_extra=1)
    recompute(obj)
    assert obj["f28"] == 30
    assert make_element(0x100, (1 << 64) + 5) == {"flag": 0, "value": 5}
    # Refusals raise the module guard type, and a mutated wide
    # heap capacity is stored back wrapped (retained capacity
    # reads at qword width, not as the wide spelling).
    try:
        make_element(True, 5)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("bool flag did not raise ThresholdStoreError")
    obj = make_obj(f28=50, f30=10,
                   scan_inline=[(0, make_element(0, 3))], scan_extra=1)
    obj["coll_heap_capacity"] = (1 << 64) + 1  # mutated post-construction
    recompute(obj)
    assert obj["coll_heap_capacity"] == 1


def test_exact_container_shapes():
    # The object/arrays/element are documented plain dict/list
    # shapes: str/dict/set array spellings iterate into records
    # nobody stored, and dict/list subclasses spell the reads.
    for kwargs in ({"scan_inline": "ab"}, {"coll_inline": {1: 2}},
                   {"scan_heap": {5}}, {"coll_heap": "xy"}):
        try:
            make_obj(**kwargs)
        except ThresholdStoreError:
            pass
        else:
            raise AssertionError(f"accepted {kwargs!r}")
    obj = make_obj(coll_size=2)
    obj["coll_inline"] = "abc"
    try:
        collection(obj)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("accepted str coll_inline in collection")

    class LyingElement(dict):
        def __getitem__(self, key):
            return {"flag": 0, "value": 5}[key]

    obj = make_obj(f28=50, f30=10, coll_size=1,
                   coll_inline=[rec(3)],
                   scan_inline=[(0, LyingElement(flag=1, value=99))],
                   scan_extra=1)
    try:
        recompute(obj)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("accepted dict-subclass element")
    # Refused before clearing: collection/minimum untouched.
    assert obj["coll_size"] == 1 and obj["f28"] == 50

    class LyingList(list):
        pass

    obj = make_obj(f28=50, f30=10, scan_extra=1)
    obj["scan_inline"] = LyingList([rec(5)])
    try:
        recompute(obj)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("accepted list-subclass scan array")
    assert obj["f28"] == 50

    class LyingObj(dict):
        pass

    obj = LyingObj(make_obj(f28=100, f30=0))
    try:
        set_threshold(obj, 5)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("accepted dict-subclass obj")
    # Exact-shape control still works end to end.
    obj = make_obj(f28=10, f30=100, scan_inline=[rec(5), rec(25)],
                   scan_extra=2)
    set_threshold(obj, 20)
    assert collection(obj) == [rec(5)] and obj["f28"] == 25


def test_exact_documented_key_sets():
    # Extra keys beside the documented object/element shapes
    # refuse before the threshold store or any collection clear;
    # a scan record past the total stays unread.
    obj = make_obj(f28=100, f30=90)
    obj["extra"] = 1
    try:
        set_threshold(obj, 50)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("object extra key accepted")
    assert obj["f30"] == 90
    bad = make_element(0, 5)
    bad["extra"] = 1
    obj = make_obj(f28=50, f30=10, coll_size=1,
                   coll_inline=[rec(3)], scan_inline=[(0, bad)],
                   scan_extra=1)
    try:
        recompute(obj)
    except ThresholdStoreError:
        pass
    else:
        raise AssertionError("element extra key accepted")
    assert obj["coll_size"] == 1 and obj["f28"] == 50
    obj = make_obj(f28=50, f30=10, scan_inline=[(0, bad)],
                   scan_extra=0)
    recompute(obj)
    assert obj["f28"] == SENTINEL


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print("ok:", name)
    print("ALL %d TESTS PASSED" % len(tests))
