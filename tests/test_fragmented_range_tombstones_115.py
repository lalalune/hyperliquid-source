"""Tests for the fragmented-range-tombstone construction model.

Run from the repository root:
    python3 tests/test_fragmented_range_tombstones_115.py

All expectations are grounded in the pinned binary evidence
(research/work-items/RE-001-fragmented-range-tombstones-115/):
the ReadOptions init map, the sort/dedup/teardown contracts, and
the host state machine. Random sort checks use fixed seeds so the
run is deterministic.
"""

import random
import sys

sys.path.insert(0, "tools")
import fragmented_range_tombstones_115 as m

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("FAIL: " + label)


def rand_entries(rng, n, dup=False):
    out = []
    for _ in range(n):
        first = rng.randrange(0, 5 if dup else 1000)
        second = rng.randrange(0, 3 if dup else 1000)
        out.append((first, second))
    return out


def test_readopts():
    opts = m.default_readopts()
    check(opts[0x2C] == 0x101, "readopts +0x2c is 0x101")
    check(opts[0x78] == -1, "readopts +0x78 is -1")
    check(opts[0x84] == 4, "readopts +0x84 is 4")
    check(opts[0x88] == 0x0100, "readopts +0x88 is 0x0100")
    check(opts[0x48] == 0, "readopts +0x48 is 0")
    check(opts[0x00] == 0 and opts[0x10] == 0, "readopts zeroes the head")
    check(opts[0x38] == 0 and opts[0x50] == 0, "readopts zeroes the middle")
    check(opts[0x80] == 0 and opts[0x34] == 0, "readopts zero bytes")
    check(len(m.READOPTS_INIT) == 15, "readopts init map has 15 stores")
    check(m.READOPTS_SPAN == 0x8A, "readopts span is 0x8a")
    check(not m.readopts_slot_48_callable(opts), "readopts +0x48 call is dead")


def test_compare():
    check(m.compare_entry((1, 2), (1, 2)) == 0, "compare equal")
    check(m.compare_entry((1, 2), (1, 3)) < 0, "compare second qword")
    check(m.compare_entry((1, 9), (2, 0)) < 0, "compare first qword wins")
    check(m.compare_entry((2, 0), (1, 9)) > 0, "compare first qword wins (2)")
    check(m.compare_entry((0, 0), (0, 1)) < 0, "compare zero first")


def test_depth_limit():
    check(m.depth_limit(0) == -2, "depth 0 -> -2")
    check(m.depth_limit(1) == 0, "depth 1 -> 0")
    check(m.depth_limit(16) == 8, "depth 16 -> 8")
    check(m.depth_limit(17) == 8, "depth 17 -> 8")
    check(m.depth_limit(32) == 10, "depth 32 -> 10")
    check(m.depth_limit(256) == 16, "depth 256 -> 16")


def test_insertion_sort():
    rng = random.Random(115)
    for n in (0, 1, 2, 3, 15, 16, 17, 40):
        for trial in range(5):
            entries = rand_entries(rng, n, dup=(trial % 2 == 0))
            got = m.insertion_sort(entries)
            check(got == sorted(entries), "insertion_sort n=%d trial=%d" % (n, trial))
    check(m.insertion_sort([(3, 1), (1, 9), (1, 2)]) == [(1, 2), (1, 9), (3, 1)],
          "insertion_sort orders by (first, second)")


def test_adjust_heap():
    rng = random.Random(1150)
    for n in (1, 2, 3, 5, 17, 33, 64):
        entries = rand_entries(rng, n)
        heap = m.make_heap(entries)
        for i in range(n):
            left = 2 * i + 1
            right = 2 * i + 2
            if left < n:
                check(m.compare_entry(heap[i], heap[left]) >= 0,
                      "heap parent >= left child n=%d" % n)
            if right < n:
                check(m.compare_entry(heap[i], heap[right]) >= 0,
                      "heap parent >= right child n=%d" % n)
        check(m.sort_heap(heap) == sorted(entries),
              "sort_heap matches sorted n=%d" % n)
    # adjust_heap on a single hole: removing the max leaves a heap.
    entries = [(9, 0), (7, 0), (8, 0), (1, 0), (2, 0), (3, 0), (4, 0)]
    got = m.adjust_heap(entries, 0, len(entries), entries[0])
    check(got[0] == (9, 0), "adjust_heap keeps the max on top")


def test_introsort_loop():
    rng = random.Random(1151)
    for n in (0, 1, 2, 15, 16, 17, 18, 33, 64, 100, 200):
        for trial in range(4):
            entries = rand_entries(rng, n, dup=(trial % 2 == 0))
            got = m.introsort_loop(entries, m.depth_limit(len(entries)))
            # introsort_loop leaves <= 16-element ranges to insertion
            # sort, so finish it the way the host does.
            got = m.final_insertion_sort(got)
            check(got == sorted(entries),
                  "introsort+final n=%d trial=%d" % (n, trial))
    # Reverse-sorted input (the partition's worst shape).
    rev = [(n, 0) for n in range(50, 0, -1)]
    part_rev = m.introsort_loop(rev, m.depth_limit(50))
    check(part_rev != rev, "introsort_loop actually partitions >16 reverse input")
    check(min(part_rev[:16]) == (1, 0),
          "introsort_loop places global minimum inside first 16 entries")
    check(m.final_insertion_sort(part_rev) == sorted(rev),
          "introsort reverse-sorted")
    # Exact 0x5f053d0 partition trace on 17-element reverse input:
    # median of (idx 1=16, idx 8=9, idx 16=1) is 9, swapped into idx 0,
    # then Hoare partition over [1, 17) splits <=9 on [0,9) and >=10 on [9,17).
    rev17 = [(n, 0) for n in range(17, 0, -1)]
    part17 = m.introsort_loop(rev17, m.depth_limit(17))
    check(part17 == [(9, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0),
                     (7, 0), (8, 0), (17, 0), (10, 0), (11, 0), (12, 0),
                     (13, 0), (14, 0), (15, 0), (16, 0)],
          "introsort_loop matches 0x5f053d0 median-to-first + Hoare partition")
    # Verify the __final_insertion_sort unguarded invariant holds across random >16 inputs:
    # the global minimum is always within the first 16 entries after introsort_loop.
    for n in (17, 25, 40, 100):
        sample = rand_entries(rng, n, dup=False)
        part = m.introsort_loop(sample, m.depth_limit(n))
        check(sorted(part) == sorted(sample),
              "introsort_loop preserves multiset n=%d" % n)
        check(min(part[:16]) == min(sample),
              "introsort_loop satisfies unguarded insertion invariant n=%d" % n)
    # All-equal input.
    eq = [(7, 7)] * 40
    check(m.final_insertion_sort(m.introsort_loop(eq, m.depth_limit(40))) == eq,
          "introsort all-equal")
    # Depth 0 forces the heapsort fallback.
    entries = rand_entries(random.Random(7), 40)
    got = m.introsort_loop(entries, 0)
    check(m.final_insertion_sort(got) == sorted(entries),
          "introsort depth-0 heapsort fallback")


def test_final_insertion_sort():
    rng = random.Random(1152)
    for n in (0, 1, 16, 17, 50):
        entries = rand_entries(rng, n, dup=True)
        check(m.final_insertion_sort(entries) == sorted(entries),
              "final_insertion_sort n=%d" % n)


def test_sort_index():
    rng = random.Random(1153)
    for n in (0, 1, 2, 16, 17, 33, 100):
        for trial in range(3):
            entries = rand_entries(rng, n, dup=(trial % 2 == 0))
            check(m.sort_index(entries) == sorted(entries),
                  "sort_index (host sequence) n=%d trial=%d" % (n, trial))


def test_dedup():
    check(m.dedup_sorted([]) == [], "dedup empty")
    check(m.dedup_sorted([(1, 2)]) == [(1, 2)], "dedup single")
    check(m.dedup_sorted([(1, 2), (1, 2), (1, 3), (1, 3), (2, 0)]) ==
          [(1, 2), (1, 3), (2, 0)], "dedup adjacent runs")
    check(m.dedup_sorted([(1, 1)] * 5) == [(1, 1)], "dedup all-equal")
    check(m.dedup_sorted([(1, 2), (1, 3)]) == [(1, 2), (1, 3)],
          "dedup keeps distinct seconds")


def test_cleanable():
    seen = []
    c = m.Cleanable()
    c.fn = lambda a, b: seen.append(("head", a, b))
    c.arg1, c.arg2 = "A", "B"
    c.chain = [(lambda a, b: seen.append(("c1", a, b)), "C", "D"),
               (lambda a, b: seen.append(("c2", a, b)), "E", "F")]
    trace = []
    c.do_cleanup(trace)
    check(seen == [("head", "A", "B"), ("c1", "C", "D"), ("c2", "E", "F")],
          "cleanable runs head then chain in order")
    check(trace[0][0] == "head" and trace[1][0] == "chain",
          "cleanable trace kinds")
    check(c.fn is None and c.chain == [], "cleanable zeroes itself")
    c.do_cleanup(trace)
    check(seen == [("head", "A", "B"), ("c1", "C", "D"), ("c2", "E", "F")],
          "cleanable second run is a no-op")


def test_release_tree():
    trace = []
    tree = {"name": "root", "child": {"name": "kid", "child": None,
                                       "sibling": {"name": "kid2", "child": None, "sibling": None}},
            "sibling": {"name": "next", "child": None, "sibling": None}}
    m.release_tree(tree, trace)
    check([t[1] for t in trace] == ["kid", "kid2", "root", "next"],
          "release order is child, node, sibling")
    m.release_tree(None, trace)
    check(len(trace) == 4, "release of None is a no-op")


def test_cache_teardown():
    invoked = []

    def reg(fn_id):
        return lambda arg: invoked.append((fn_id, arg))

    registry = {1: reg(1), 2: reg(2)}
    # Ready cache: sort, dedup, invoke survivors in sorted order,
    # run head + chain, then the common tail.
    cache = m.TombstoneCache(index_entries=[(30, 2), (10, 1), (10, 1), (20, 2)],
                             ready=True)
    cache.cleanable.fn = lambda a, b: invoked.append(("head", a))
    cache.cleanable.arg1 = "H"
    cache.cleanable.chain = [(lambda a, b: invoked.append(("chain", a)), "C", None)]
    cache.nodes_80 = ["n80"]
    cache.tree_60 = {"name": "t60", "child": None, "sibling": None}
    cache.buffers["+0x00"] = "buf"
    trace = []
    cache.teardown(registry, trace)
    check(invoked[:3] == [(1, 10), (2, 20), (2, 30)],
          "teardown invokes deduped entries in sorted order")
    check(("head", "H") in invoked and ("chain", "C") in invoked,
          "teardown runs head and chain cleanups")
    check(trace[0] == "ready_sort" and trace[1] == "ready_dedup",
          "teardown ready trace starts with sort/dedup")
    check("zero_98_b0" in trace and trace[-1] == "delete_cache",
          "teardown zeroes cleanups and deletes the cache")
    check(("free_node_80", "n80") in trace, "teardown frees +0x80 nodes")
    check(("node", "t60") in trace, "teardown releases the +0x60 tree")
    check(("free_buffer", "+0x00") in trace, "teardown frees buffers")
    # Not-ready cache: entries are NOT invoked, array just freed.
    invoked.clear()
    cache2 = m.TombstoneCache(index_entries=[(10, 1)], ready=False)
    trace2 = []
    cache2.teardown(registry, trace2)
    check(invoked == [], "not-ready teardown never invokes entries")
    check("ready_sort" not in trace2 and "free_index_array" in trace2,
          "not-ready teardown frees the array directly")


def test_teardown_null_index_begin():
    # The cache ctor zeroes +0xc0/+0xc8 (0x5f374ec) and +0xd0
    # (0x5f374e1); teardown frees +0xc0 only when it is non-null
    # (0x5f0a590 test %rbp,%rbp; 0x5f0a593 je 0x5f0a5a8).
    for ready in (0, 1):
        seen = []
        cache = m.TombstoneCache(ready=ready)
        cache.cleanable.fn = lambda a, b: seen.append("head")
        trace = []
        cache.teardown({}, trace)
        check("free_index_array" not in trace,
              "null index begin is never freed")
        check(seen == ["head"] and trace[-1] == "delete_cache",
              "null index begin still runs the rest of the teardown")
        # An allocated array is freed, even once its end is reset.
        cache = m.TombstoneCache(index_entries=[(5, 9)], ready=ready)
        trace = []
        cache.teardown({9: lambda arg: None}, trace)
        check(trace.count("free_index_array") == 1,
              "allocated index array is freed once")


def test_build_iterator():
    owner = {"+0x10": "user_cmp", "+0x31": 0, "+0x60": "f60",
             "+0x6c": "f6c", "+0xa58": "rep", "+0xc58": "c58"}
    it = m.build_iterator(owner, rep_iterator="rep_iter")
    check(it["+0x00"].startswith("vtable 0x64cc648"), "iterator vtable")
    check(it["+0x30"] == "c58", "iterator +0x30 is owner+0xc58")
    check(it["+0x38"].startswith("vtable 0x64cc610"), "iterator KeyComparator")
    check(it["+0x40"].startswith("vtable 0x64c8ff8"), "iterator InternalKeyComparator")
    check(it["+0x48"] == "user_cmp", "iterator +0x48 is owner+0x10")
    check(it["+0x50"] == "rep_iter", "iterator +0x50 is the rep iterator")
    check(it["+0x5a"] == 1, "iterator +0x5a is owner+0x31 ^ 1")
    check(it["+0x60"] == "f6c" and it["+0x78"] == "f60", "iterator +0x60/+0x78")
    check(it["+0x28"] == 0 and it["+0x68"] == 0 and it["+0x70"] == 0,
          "iterator zero fields")
    owner2 = dict(owner, **{"+0x31": 1})
    check(m.build_iterator(owner2, None)["+0x5a"] == 0,
          "iterator +0x5a flips with owner+0x31")


def test_host():
    fields = {"+0x10": "user_cmp", "+0x31": 0, "+0x60": "f60",
              "+0x6c": "f6c", "+0xa58": "rep", "+0xc58": "c58"}
    # Flag set: early return, nothing built.
    owner = m.Owner(fields, already_built=True,
                    old_cache=m.TombstoneCache(ready=True))
    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), {})
    check(trace == ["early_return"], "host early return on +0xa60")
    check(new_cache is None, "host early return builds nothing")
    check(owner.cache is not None, "host early return keeps the old cache")
    # Flag clear, no old cache: build, install, destroy iterator.
    owner = m.Owner(fields, already_built=False, old_cache=None)
    built = []
    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, lambda it: built.append(it) or m.TombstoneCache(), {})
    check(trace == ["build_iterator", "build_cache", "destroy_iterator",
                    "free_scratch", "install_cache"],
          "host rebuild trace without an old cache")
    check(owner.cache is new_cache, "host installs the new cache")
    check(built and built[0]["+0x00"].startswith("vtable 0x64cc648"),
          "host builds the temp iterator first")
    # Flag clear with a live old cache: the teardown runs.
    old = m.TombstoneCache(index_entries=[(5, 9)], ready=True)
    registry = {9: lambda arg: None}
    owner = m.Owner(fields, already_built=False, old_cache=old)
    trace, _ = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), registry)
    check("ready_sort" in trace and "delete_cache" in trace,
          "host rebuild tears down the live old cache")


def test_native_width():
    check(m.compare_entry((2 ** 64 + 1, 0), (2, 0)) == -1,
          "entry first qword wraps")
    check(m.compare_entry((1, True), (2, 0)) == -1,
          "second qword unread when first differs")
    check(m.sort_index([(2 ** 64 + 1, 0), (2, 0)]) == [(1, 0), (2, 0)],
          "sort_index stores exact qwords")
    check(m.dedup_sorted([(1, 2), (2 ** 64 + 1, 2)]) == [(1, 2)],
          "dedup collapses wrapped qword duplicate")
    check(not m.readopts_slot_48_callable({0x48: 2 ** 64}),
          "readopts +0x48 qword wraps to null")
    cache = m.TombstoneCache(index_entries=[(5, 2 ** 64 + 9)],
                              ready=257)
    trace = []
    cache.teardown({9: lambda arg: None}, trace)
    check(("entry_dtor", 5, 9) in trace,
          "ready byte 257 runs teardown with wrapped fn-id")
    quiet = m.TombstoneCache(index_entries=[(5, 9)], ready=256)
    trace = []
    quiet.teardown({}, trace)
    check("ready_sort" not in trace and "delete_cache" in trace,
          "ready byte 256 skips ready phase, tail still runs")
    fields = {"+0x10": 0, "+0x31": 256, "+0x60": 0, "+0x6c": 0,
              "+0xc58": 0}
    check(m.build_iterator(fields, "r")["+0x5a"] == 1,
          "owner +0x31 read as byte before xor")
    # 0x5f0a4c4..0x5f0a4c7: mov 0x6c(%rbx),%eax; mov %rax,0x60(%rbp)
    # zero-extends 32-bit owner+0x6c into 64-bit iterator+0x60.
    fields_wide = dict(fields, **{"+0x6c": (1 << 32) | 0x42})
    check(m.build_iterator(fields_wide, "r")["+0x60"] == 0x42,
          "owner +0x6c zero-extended from 32 to 64 bits")
    # 0x61bd0e4..0x61bd0ea: DoCleanup returns immediately when head fn (+0x0) is null.
    seen_null_head = []
    c_null = m.Cleanable()
    c_null.chain = [(lambda a, b: seen_null_head.append((a, b)), "X", "Y")]
    c_null.do_cleanup([])
    check(seen_null_head == [] and len(c_null.chain) == 1,
          "Cleanable.do_cleanup skips chain when head fn is null")
    # 0x5f0a6a8 (movb $0, 0xb8(%r12)), 0x5f0a799 (reset end=begin),
    # 0x5f0a7a1..0x5f0a80b (null head skips chain; zero +0x98/+0xb0 only).
    seen_td = []
    td_cache = m.TombstoneCache(index_entries=[(5, 9)], ready=1)
    td_cache.cleanable.arg1 = "keep-a1"
    td_cache.cleanable.arg2 = "keep-a2"
    td_cache.cleanable.chain = [(lambda a, b: seen_td.append((a, b)), "C", "D")]
    td_trace = []
    td_cache.teardown({9: lambda arg: seen_td.append(("dtor", arg))}, td_trace)
    check(td_cache.ready == 0, "teardown clears ready byte +0xb8")
    check(td_cache.index == [], "teardown resets index end to begin (+0xc8)")
    check(seen_td == [("dtor", 5)],
          "teardown skips +0xb0 chain when +0x98 head fn is null")
    check(td_cache.cleanable.fn is None and td_cache.cleanable.chain == []
          and td_cache.cleanable.arg1 == "keep-a1"
          and td_cache.cleanable.arg2 == "keep-a2",
          "teardown zeroes +0x98/+0xb0 without clearing +0xa0/+0xa8")
    owner = m.Owner(fields, already_built=256, old_cache=None)
    trace, _ = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), {})
    check(trace[0] == "build_iterator",
          "already-built byte 256 does not early-return")
    owner = m.Owner(None, already_built=257, old_cache=None)
    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), {})
    check(trace == ["early_return"] and new_cache is None,
          "already-built byte 257 early-returns unread fields")
    try:
        m.compare_entry((True, 0), (1, 0))
    except ValueError:
        check(True, "bool entry qword refused")
    else:
        check(False, "bool entry qword refused")


def test_exact_entry_and_count():
    class Count(int):
        pass

    class Pair(tuple):
        pass

    # Genuine pairs (tuple or list) and counts are unchanged, and the
    # lazy second-qword read pinned above still holds.
    check(m.sort_index([[1, 2], (0, 0)]) == [(0, 0), (1, 2)],
          "exact list/tuple entry pairs still sort")
    check(m.depth_limit(16) == 8, "exact count depth unchanged")
    for label, thunk in [
            ("depth bool count refused", lambda: m.depth_limit(True)),
            ("depth subclass count refused",
             lambda: m.depth_limit(Count(16))),
            ("depth negative count refused", lambda: m.depth_limit(-16)),
            ("depth float count refused", lambda: m.depth_limit(16.0)),
            ("sort extra entry element refused",
             lambda: m.sort_index([(1, 2, 999)])),
            ("dedup dict entry refused",
             lambda: m.dedup_sorted([{0: 1, 1: 2}])),
            ("compare extra entry element refused",
             lambda: m.compare_entry((1, 2, 999), (1, 2))),
            ("compare tuple-subclass entry refused",
             lambda: m.compare_entry(Pair((1, 2)), (1, 2))),
            ("sort short entry refused", lambda: m.sort_index([(1,)])),
    ]:
        try:
            thunk()
        except ValueError:
            check(True, label)
        else:
            check(False, label)



def test_deleted_module_fields():
    cases = [
        ("MASK64", lambda: m._qword(1, "x")),
        ("MASK8", lambda: m._byte(1, "x")),
        ("_byte", lambda: m._flag_byte(1, "x")),
        ("READOPTS_INIT", lambda: m.default_readopts()),
        ("compare_entry", lambda: m._less((1, 2), (1, 3))),
        ("_less", lambda: m.insertion_sort([(1, 2)])),
    ]
    for field, call in cases:
        saved = getattr(m, field)
        delattr(m, field)
        try:
            try:
                call()
            except ValueError as exc:
                check("missing field" in str(exc),
                      "deleted %s refused with ValueError" % field)
            else:
                check(False, "deleted %s refused" % field)
        finally:
            setattr(m, field, saved)



def test_release_tree_deep_chains():
    # A child chain (and a sibling chain) far deeper than the
    # interpreter recursion limit must release in full, in the
    # documented child, node, sibling order; the recursive walk
    # raised RecursionError part-way through such a chain.
    depth = 5000
    node = None
    for i in range(depth):
        node = {"name": i, "child": node, "sibling": None}
    trace = []
    m.release_tree(node, trace)
    check([t[1] for t in trace] == list(range(depth)),
          "deep child chain releases innermost first, in full")
    node = None
    for i in reversed(range(depth)):
        node = {"name": i, "child": None, "sibling": node}
    trace = []
    m.release_tree(node, trace)
    check([t[1] for t in trace] == list(range(depth)),
          "deep sibling chain releases in order, in full")

def test_zero_pointer_qwords_treated_as_null():
    # 0x61bd0e7 / 0x5f059c3 / 0x5f0a570 / 0x5f0a590 / 0x5f0a7a1:
    # zero 64-bit pointer qwords (0 and 1<<64) act as null pointers.
    for null_ptr in (0, 1 << 64):
        c = m.Cleanable()
        c.fn = null_ptr
        c.chain = [(lambda a, b: (_ for _ in ()).throw(AssertionError("ran chain")), 1, 2)]
        tr = []
        c.do_cleanup(tr)
        check(tr == [], "Cleanable.do_cleanup skips zero qword head fn")

        tr2 = []
        m.release_tree({"name": "root", "child": null_ptr, "sibling": null_ptr}, tr2)
        check(tr2 == [("node", "root")], "release_tree treats zero qword child/sibling as null")

        tc = m.TombstoneCache(index_entries=None, ready=True)
        tc.index = null_ptr
        tc.cleanable.fn = null_ptr
        tc.tree_60 = null_ptr
        tc.buffers = {"+0x00": null_ptr, "+0x18": null_ptr, "+0x30": null_ptr}
        tr3 = []
        tc.teardown({}, tr3)
        check("free_index_array" not in tr3 and ("free_buffer", "+0x00") not in tr3,
              "TombstoneCache.teardown skips zero qword index/cleanable/tree/buffers")

        fields = {"+0x10": 1, "+0x31": 0, "+0x60": 2, "+0x6c": 3, "+0xa58": 4, "+0xc58": 5}
        owner = m.Owner(fields, already_built=False, old_cache=null_ptr)
        tr4, nc = m.construct_fragmented_range_tombstones(owner, lambda it: m.TombstoneCache(), {})
        check("delete_cache" not in tr4 and isinstance(nc, m.TombstoneCache),
              "construct skips teardown when old_cache is zero pointer qword")


def main():
    test_deleted_module_fields()
    test_readopts()
    test_compare()
    test_depth_limit()
    test_insertion_sort()
    test_adjust_heap()
    test_introsort_loop()
    test_final_insertion_sort()
    test_sort_index()
    test_dedup()
    test_cleanable()
    test_release_tree()
    test_release_tree_deep_chains()
    test_cache_teardown()
    test_teardown_null_index_begin()
    test_build_iterator()
    test_host()
    test_native_width()
    test_exact_entry_and_count()
    test_zero_pointer_qwords_treated_as_null()
    print("%d tests passed" % CHECKS[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
