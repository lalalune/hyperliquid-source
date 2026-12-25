"""Tests for tools/range_tombstone_cache_115.py.

Every expectation is grounded in the evidence packet
research/work-items/RE-001-range-tombstone-cache-115/: the excerpts,
the census, the catalogue's vendor attribution (MemTable::
NewRangeTombstoneIteratorInternal / FragmentedRangeTombstoneIterator
ctors / PhysicalCoreID / _M_release / Cleanable::DoCleanup) and the
re-derived picker/seed routines. Run:
    python3 tests/test_range_tombstone_cache_115.py
"""

import os
import sys
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from range_tombstone_cache_115 import (
    ATOMIC_FLAG_ADDR, CountedBase, Cleanable, Owner, ShardTable40,
    SlotObject, ThreadSeed, TombstoneCache, TombstoneList, TreeNode,
    atomic_rmw, cpuid_logical_count, iterator_from_cache,
    iterator_from_list, mersenne_step, pick_shard, release_tree,
    teardown_cache, _hash_bytes,
)


def check(name, cond):
    assert cond, name
    return 1


def _ref_mersenne_step(seed):
    """The host's seed-advance instruction sequence, followed
    literally: x = seed * 0x41a7 (64-bit); folded =
    (x & 0x7fffffff) + (x >> 31); subtract 0x7fffffff once when the
    sum is negative as a signed 32-bit value."""
    x = (seed * 0x41A7) & 0xFFFFFFFFFFFFFFFF
    folded = (x & 0x7FFFFFFF) + (x >> 31)
    if folded & 0x80000000:
        folded -= 0x7FFFFFFF
    return folded & 0xFFFFFFFF


def _owner(shift=3):
    return Owner(shift, 1 << shift)


def _cmp():
    return {"plus8": 0xCAFEBABE}


def main():
    n = 0

    # --- Picker 0x60d5cd0: cpuid leaf 0 -> -1; else EBX>>24.
    n += check("picker no leaf", cpuid_logical_count(0, 0) == -1)
    n += check("picker 8 cores", cpuid_logical_count(1, 0x08000000) == 8)
    n += check("picker 16 cores", cpuid_logical_count(7, 0x10000000) == 16)
    n += check("picker 1 core", cpuid_logical_count(13, 0x01000000) == 1)
    n += check("picker low bits ignored",
               cpuid_logical_count(7, 0x08FFFFFF) == 8)

    # --- Shard mask: source & ((1 << shift) - 1).
    n += check("shard exact", pick_shard(5, 3) == 5)
    n += check("shard wraps", pick_shard(9, 3) == 1)
    n += check("shard big", pick_shard(0x123, 4) == 3)
    n += check("shard shift 0", pick_shard(0x7FFFFFFF, 0) == 0)
    n += check("shard shift 4", pick_shard(0x7FFFFFFF, 4) == 15)

    # --- Picker/shard operands are native exact ints: bool and
    # int-subclass spellings used to be accepted (a bool exponent
    # silently masked to one bit) and float spellings crashed with
    # a raw TypeError; all are refused with ValueError now, while
    # exact-int results above are unchanged.
    class _IntSubclass(int):
        pass

    def _refused_early(fn):
        try:
            fn()
        except ValueError:
            return True
        return False

    for _bad in (True, _IntSubclass(1), 1.0, "1", None):
        n += check("picker max_leaf exact int",
                   _refused_early(
                       lambda v=_bad: cpuid_logical_count(v, 0x08000000)))
        n += check("picker leaf1_ebx exact int",
                   _refused_early(
                       lambda v=_bad: cpuid_logical_count(1, v)))
        n += check("shard source exact int",
                   _refused_early(lambda v=_bad: pick_shard(v, 3)))
        n += check("shard exponent exact int",
                   _refused_early(lambda v=_bad: pick_shard(5, v)))

    # --- LCG seed step, against the literal instruction sequence.
    for seed in (0, 1, 2, 0x41A7, 0x12345678, 0x7FFFFFFE, 0x7FFFFFFF):
        n += check("step %#x" % seed,
                   mersenne_step(seed) == _ref_mersenne_step(seed))
    n += check("step 1", mersenne_step(1) == 0x41A7)
    # 0x605e1de / 0x5f0ad79: mov (%rax),%edx zero-extends 32-bit seed.
    n += check("step wide seed 2**32 reads low dword 0",
               mersenne_step(1 << 32) == 0)
    n += check("step wide seed 2**32+1 reads low dword 1",
               mersenne_step((1 << 32) + 1) == 0x41A7)
    n += check("step stays in range",
               all(0 < mersenne_step(s) <= 0x7FFFFFFF
                   for s in (1, 7, 12345, 0x7FFFFFFF)))
    n += check("step 0x7fffffff stays", mersenne_step(0x7FFFFFFF) == 0x7FFFFFFF)

    # --- ThreadSeed: first use hashes, then caches; 0 becomes 1.
    ts = ThreadSeed(b"\x01\x02\x03\x04\x05\x06\x07\x08")
    first = ts.pointer()
    n += check("seed hashes tid",
               first == (_hash_bytes(b"\x01\x02\x03\x04\x05\x06\x07\x08",
                                     0xC70F6907) & 0x7FFFFFFF))
    n += check("seed cached", ts.pointer() == first)
    ts.store(0x41A7)
    n += check("seed stored", ts.pointer() == 0x41A7)
    ts2 = ThreadSeed(b"\x00" * 8)
    n += check("seed nonzero", ts2.pointer() != 0)

    # --- Atomicity selector at 0x64ed290.
    n += check("atomic flag addr", ATOMIC_FLAG_ADDR == 0x64ED290)
    n += check("atomic flag 0", atomic_rmw(0) is True)
    n += check("atomic flag 1", atomic_rmw(1) is False)

    # --- CountedBase 0x5d350c0: packed qword, add_ref, release.
    cb = CountedBase()
    n += check("counted fresh packed", cb.packed() == 0x100000001)
    n += check("counted release fast path disposes", cb.release() is True)
    # 0x5d35117: movq $0x0,0x8(%rdi) zeroes both use and weak dwords.
    n += check("counted fast path zeroes use and weak",
               cb.use == 0 and cb.weak == 0 and cb.packed() == 0)
    cb2 = CountedBase()
    cb2.add_ref()
    n += check("counted add_ref", cb2.use == 2)
    n += check("counted release no dispose", cb2.release() is False)
    n += check("counted release to 1", cb2.use == 1)
    n += check("counted second release disposes", cb2.release() is True)
    cb3 = CountedBase(use=1, weak=2)
    n += check("counted weak2 no fast path", cb3.release() is True)
    # 0x5d35140 -> 0x5d35070: slow-path dispose decrements weak dword.
    n += check("counted weak2 use 0 weak 1", cb3.use == 0 and cb3.weak == 1)
    cb_wrap = CountedBase(use=0, weak=2)
    n += check("counted use 0 wraps to u32 max",
               cb_wrap.release() is False and cb_wrap.use == 0xFFFFFFFF)
    cb_wrap.add_ref()
    n += check("counted add_ref wraps u32 max to 0", cb_wrap.use == 0)
    cb4 = CountedBase(use=3, weak=1)
    n += check("counted use3 no dispose", cb4.release() is False)
    n += check("counted use3 to 2", cb4.use == 2)
    n += check("counted use3 second", cb4.release() is False)
    n += check("counted use3 third disposes", cb4.release() is True)

    # --- Cleanable 0x61bd0c0 / 0x61bd0e0. DoCleanup has no stores to
    # the embedded head (+0x0) or next (+0x18), on either path.
    for label, null_head in (("None", None), ("0", 0), ("2**64", 2**64)):
        cl = Cleanable()
        cl.head = null_head
        cl.next = "embedded-next-" + label
        n += check("cleanable null head %s calls" % label,
                   cl.do_cleanup() == [])
        n += check("cleanable null head %s preserved" % label,
                   cl.head is null_head
                   and cl.next == "embedded-next-" + label)
    cl = Cleanable()
    first = cl.add("fn-a", 1, 2)
    cl.add("fn-b", 3, 4)
    cl.next = "live-embedded-next"
    head_before = cl.head
    calls = cl.do_cleanup()
    n += check("cleanable head first", calls[0] == ("fn-b", 3, 4))
    n += check("cleanable chain second", calls[1] == ("fn-a", 1, 2))
    n += check("cleanable live head preserved", cl.head is head_before)
    n += check("cleanable live embedded next preserved",
               cl.next == "live-embedded-next")
    n += check("cleanable live chain links preserved",
               head_before["next"] is first and first["next"] is None)
    for label, terminal in (("None", None), ("0", 0), ("2**64", 2**64)):
        cl = Cleanable()
        node = cl.add("fn-" + label, 1, 2)
        node["next"] = terminal
        cl.next = "live-next-" + label
        n += check("cleanable chain next %s calls" % label,
                   cl.do_cleanup() == [("fn-" + label, 1, 2)])
        n += check("cleanable chain next %s preserved" % label,
                   cl.head is node and node["next"] is terminal
                   and cl.next == "live-next-" + label)

    # --- Node-tree release 0x5f059b0: child first, then node, then sibling.
    leaf = TreeNode("leaf")
    mid = TreeNode("mid", child=leaf)
    root = TreeNode("root", child=mid, sibling=TreeNode("sib"))
    n += check("tree release order",
               release_tree(root) == ["leaf", "mid", "root", "sib"])
    n += check("tree release null", release_tree(None) == [])
    single = TreeNode("only")
    n += check("tree release single", release_tree(single) == ["only"])

    # --- The 0x80-byte list the host builds.
    fields = {"field_10": "o10", "field_31": 1, "field_60": "o60",
              "field_6c": "o6c", "field_c58": "oc58",
              "vtable_slot_90": lambda: "slot90"}
    lst = TombstoneList(fields)
    n += check("list size", TombstoneList.SIZE == 0x80)
    n += check("list vtable", lst.vtable == 0x64CC638 + 0x10)
    n += check("list field 30", lst.field_30 == "oc58")
    n += check("list field 38", lst.field_38 == 0x64CC600 + 0x10)
    n += check("list field 40", lst.field_40 == 0x64C8FE8 + 0x10)
    n += check("list field 48", lst.field_48 == "o10")
    n += check("list field 50", lst.field_50 == "slot90")
    n += check("list field 5a flips", lst.field_5a == 0)
    n += check("list field 60", lst.field_60 == "o6c")
    n += check("list field 78", lst.field_78 == "o60")
    n += check("list field 28 zero", lst.field_28 == 0)
    n += check("list cleanable fresh", lst.cleanable.head is None)
    lst.destroy_via_slot1()
    n += check("list destroyed", lst.destroyed is True)

    # --- The 0xe8-byte cache built by 0x5f37410.
    entries = [("k1", 10), ("k2", 20), ("k3", 5)]
    cache = TombstoneCache(entries)
    n += check("cache size", TombstoneCache.SIZE == 0xE8)
    n += check("cache count", cache.count_d8 == 3)
    n += check("cache total", cache.total_size_e0 == 35)
    n += check("cache empty count", TombstoneCache([]).count_d8 == 0)
    n += check("cache empty total", TombstoneCache([]).total_size_e0 == 0)
    n += check("cache not finalized", cache.finalized is False)
    cache.finalize()
    n += check("cache finalized", cache.finalized is True)
    n += check("cache flag clear", cache.flag_b8 == 0)

    # --- Cache teardown order (host 0x5f0ac24..0x5f0ad26).
    old = TombstoneCache([("a", 1)])
    old.flag_b8 = 1
    old.index = ["e1", "e2"]
    old.list80 = ["n80"]
    old.list60 = [TreeNode("n60")]
    old.buffers = {"30": "b30", "18": "b18", "00": "b00"}
    old.cleanable.add("fn-x", 9, 9)
    old.cleanable.next = "old-cleanable-next"
    steps = teardown_cache(old)
    n += check("teardown order", steps == [
        "array_fixup", "cleanup_chain", "delete_index_array",
        "do_cleanup_98", "free_list80_node", "release_list60_node",
        "free_buffer_30", "free_buffer_18", "free_buffer_00",
        "delete_cache"])
    n += check("teardown empties", old.index == [] and old.list80 == []
               and old.list60 == [] and old.flag_b8 == 0)
    n += check("teardown flag_b8 caller zeroes cleanable",
               old.cleanable.head is None and old.cleanable.next is None)
    old2 = TombstoneCache([])
    old2_node = old2.cleanable.add("fn-y", 8, 8)
    old2.cleanable.next = "non-flag-next"
    steps2 = teardown_cache(old2)
    n += check("teardown minimal", steps2 == ["do_cleanup_98",
                                               "delete_cache"])
    n += check("teardown non-flag cleanup preserves cleanable",
               old2.cleanable.head is old2_node
               and old2.cleanable.next == "non-flag-next")

    # --- Ctor A 0x5f31380 field layout.
    # 0x5f31444: movdqu 0x18(%r12),%xmm0 loads [list+0x18, list+0x20];
    # 0x5f3144b: movlpd 0x8(%r12),%xmm0 overwrites low qword only -> [list+0x8, list+0x20].
    raw = {"plus8": "L+8", "plus18": "L+0x18", "plus20": "L+0x20"}
    cmp = _cmp()
    it_a = iterator_from_list(raw, cmp, 42, "slice", 7)
    n += check("ctorA vtable", it_a["vtable"] == 0x64CCAE0 + 0x10)
    n += check("ctorA cmp twice", it_a["field_28"] == 0xCAFEBABE
               and it_a["field_30"] == 0xCAFEBABE)
    n += check("ctorA cmp pair", it_a["field_38"] is cmp
               and it_a["field_40"] == 0xCAFEBABE)
    n += check("ctorA shared null", it_a["shared_ptr"] is None)
    n += check("ctorA list", it_a["field_68"] is raw)
    n += check("ctorA seq", it_a["field_70"] == 42)
    n += check("ctorA arg6", it_a["field_78"] == 7)
    n += check("ctorA slice", it_a["field_80"] == "slice")
    n += check("ctorA bounds", it_a["field_88"] == "L+8"
               and it_a["field_90"] == "L+0x20"
               and it_a["field_98"] == "L+8"
               and it_a["field_a0"] == "L+0x20")
    n += check("ctorA tail", it_a["field_a8"] == "self+0xb8"
               and it_a["field_b0"] == 0 and it_a["field_b8"] == 0)

    # --- Ctor B 0x5f315a0 field layout.
    obj = SlotObject()
    cache_b = TombstoneCache([("k", 3)])
    cache_b.bound_08 = "C+8"
    cache_b.bound_20 = "C+0x20"
    obj.cache = cache_b
    ctrl_b = CountedBase()
    shared = (obj, ctrl_b)
    it_b = iterator_from_cache(shared, cmp, 99, {"plus8": 5}, 11)
    n += check("ctorB vtable", it_b["vtable"] == 0x64CCAE0 + 0x10)
    n += check("ctorB shared copied", it_b["shared_ptr"] == shared)
    n += check("ctorB ctrl bumped", ctrl_b.use == 2)
    n += check("ctorB cache", it_b["field_68"] is cache_b)
    n += check("ctorB seq", it_b["field_70"] == 99)
    n += check("ctorB arg6", it_b["field_78"] == 11)
    n += check("ctorB slice kept", it_b["field_80"] == {"plus8": 5})
    n += check("ctorB bounds", it_b["field_88"] == "C+8"
               and it_b["field_90"] == "C+0x20"
               and it_b["field_98"] == "C+8"
               and it_b["field_a0"] == "C+0x20")
    it_b2 = iterator_from_cache(shared, cmp, 1, {"plus8": 0}, 0)
    n += check("ctorB empty slice null", it_b2["field_80"] is None)
    it_b3 = iterator_from_cache(shared, cmp, 1, None, 0)
    n += check("ctorB null slice null", it_b3["field_80"] is None)

    # --- Host end to end: flag path bypasses the slot.
    owner = _owner()
    it_f, tr_f = owner.new_range_tombstone_iterator_internal(
        [("k", 1)], 7, True, _cmp(), None, 0, 8, 0x08000000, b"\x00" * 8)
    n += check("flag path trace", tr_f == ["flag_path_ctor_a"])
    n += check("flag path no slot", all(s is None for s in owner.slots))
    n += check("flag path iterator", it_f["shared_ptr"] is None
               and it_f["field_70"] == 7)

    # --- Host end to end: first shard call builds, second reuses.
    owner2 = _owner()
    entries2 = [("a", 4), ("b", 6)]
    it1, tr1 = owner2.new_range_tombstone_iterator_internal(
        entries2, 3, False, _cmp(), None, 0, 8, 0x08000000, b"\x00" * 8)
    n += check("first call builds", tr1 == [
        "shard_0", "locker_claim", "mutex_lock", "build_list",
        "build_cache", "install_cache", "destroy_list",
        "set_ready_unlock", "release_claim_ref"])
    n += check("first call cache", it1["cache"] is not None
               and it1["cache"].count_d8 == 2
               and it1["cache"].total_size_e0 == 10)
    n += check("first call cache finalized", it1["cache"].finalized is True)
    slot0 = owner2.slots[0]
    n += check("first call slot ready", slot0[0].ready is True)
    n += check("first call use count", slot0[1].use == 2)
    it2, tr2 = owner2.new_range_tombstone_iterator_internal(
        entries2, 3, False, _cmp(), None, 0, 8, 0x08000000, b"\x00" * 8)
    n += check("second call reuses", tr2 == [
        "shard_0", "locker_claim", "ready_ctor_b", "release_claim_ref"])
    n += check("second call same cache", it2["cache"] is it1["cache"])
    n += check("second call use count", slot0[1].use == 3)

    # --- Host: a cache present but not ready takes the mutex path.
    owner3 = _owner()
    pre = TombstoneCache([("z", 9)])
    pre.finalize()
    obj3 = SlotObject()
    obj3.cache = pre
    owner3.slots[0] = (obj3, CountedBase())
    it3, tr3 = owner3.new_range_tombstone_iterator_internal(
        [], 1, False, _cmp(), None, 0, 8, 0x08000000, b"\x00" * 8)
    n += check("present cache trace", tr3 == [
        "shard_0", "locker_claim", "mutex_lock", "cache_present_ctor_b",
        "release_claim_ref"])
    n += check("present cache kept", it3["cache"] is pre)
    n += check("present cache unlocked", obj3.mutex_locked is False)

    # --- Host: picker -1 falls back to the advanced seed.
    owner4 = _owner()
    tid = b"\x10\x20\x30\x40\x50\x60\x70\x80"
    seed = ThreadSeed(tid)
    first_seed = seed.pointer()
    owner4.thread_seed = seed
    it4, tr4 = owner4.new_range_tombstone_iterator_internal(
        [("k", 1)], 1, False, _cmp(), None, 0, 0, 0, tid)
    want_idx = mersenne_step(first_seed) & 0x7
    n += check("seed fallback shard", tr4[0] == "shard_%d" % want_idx)
    n += check("seed advanced once",
               owner4.thread_seed.pointer() == mersenne_step(first_seed))

    # --- Shard helper 0x605e170: 0x40 stride, TLS record.
    st = ShardTable40(3, 8)
    slot_ptr, rec = st.shard_pointer(5, None, b"\x00" * 8)
    n += check("shard40 slot", slot_ptr == "slot5")
    n += check("shard40 tls record", rec == (5 | (1 << 3)))
    n += check("shard40 tls stored", st.tls_record == rec)
    slot_ptr2, rec2 = st.shard_pointer(13, None, b"\x00" * 8)
    n += check("shard40 masks", slot_ptr2 == "slot5" and rec2 == rec)
    seed40 = ThreadSeed(b"\x01" * 8)
    sv = seed40.pointer()
    slot_ptr3, rec3 = st.shard_pointer(-1, seed40, b"\x01" * 8)
    want3 = mersenne_step(sv) & 0x7
    n += check("shard40 seed fallback",
               slot_ptr3 == "slot%d" % want3
               and rec3 == (want3 | (1 << 3)))
    # 0x605e180: test %eax,%eax; js 0x605e1d0 treats bit-31-set
    # unsigned dword spellings (e.g. 0x80000000) as negative.
    seed40b = ThreadSeed(b"\x02" * 8)
    svb = seed40b.pointer()
    slot_ptr4, rec4 = st.shard_pointer(0x80000000, seed40b, b"\x02" * 8)
    want4 = mersenne_step(svb) & 0x7
    n += check("shard40 signed dword 0x80000000 takes seed fallback",
               slot_ptr4 == "slot%d" % want4
               and rec4 == (want4 | (1 << 3)))
    # 0x605e190: shl %cl,%ebx masks shift mod 32 -> shift 32 gives mask 0.
    n += check("shard shift 32 masks mod 32", pick_shard(0x123, 32) == 0)

    # --- Null qword pointers: 0 / 2**64 spell the same null as None
    # for the tree child/sibling, Cleanable head/chain, shared_ptr
    # control block, slice, cache buffers and slot cache pointers.
    n += check("release_tree null qword root", release_tree(0) == [])
    n += check("release_tree null qword child",
               release_tree(TreeNode("a", child=0)) == ["a"])
    n += check("release_tree null qword sibling",
               release_tree(TreeNode("a", sibling=2**64)) == ["a"])
    cl = Cleanable()
    cl.head = 0
    cl.next = "null-qword-next"
    head_before = cl.head
    n += check("cleanable null qword head preserved",
               cl.do_cleanup() == [] and cl.head is head_before
               and cl.next == "null-qword-next")
    cl2 = Cleanable()
    cl2_node = cl2.add("f1", 1, 2)
    cl2_node["next"] = 2**64
    n += check("cleanable null qword chain next preserved",
               cl2.do_cleanup() == [("f1", 1, 2)]
               and cl2.head is cl2_node and cl2_node["next"] == 2**64)
    cache_nq = TombstoneCache([("k", 1)])
    cache_nq.buffers = {"30": 0, "18": 2**64, "00": "buf"}
    n += check("teardown null qword buffers not freed",
               teardown_cache(cache_nq) == ["do_cleanup_98",
                                            "free_buffer_00",
                                            "delete_cache"])
    obj_nq = SlotObject()
    obj_nq.cache = TombstoneCache([("k", 1)])
    it_nq = iterator_from_cache((obj_nq, 0), _cmp(), 1, 0, 0)
    n += check("ctor B null qword ctrl and slice",
               it_nq["shared_ptr"][1] is None
               and it_nq["field_80"] is None)

    # Null control qwords skip both _M_release and its trace event. Exact
    # traces also pin every other step on all three host paths.
    obj_h = SlotObject()
    owner_nq = Owner(0, 1)
    owner_nq.slots[0] = (obj_h, 0)
    it_h, tr_h = owner_nq.new_range_tombstone_iterator_internal(
        [("k", 1)], 1, False, _cmp(), None, 0, 1, 1 << 24, b"\x00" * 8)
    n += check("host null ctrl lazy trace without release", tr_h == [
        "shard_0", "locker_claim", "mutex_lock", "build_list",
        "build_cache", "install_cache", "destroy_list",
        "set_ready_unlock"])
    n += check("host null ctrl lazy normalization",
               it_h["shared_ptr"][1] is None and it_h["cache"] is obj_h.cache
               and obj_h.ready is True and obj_h.mutex_locked is False)

    obj_ready = SlotObject()
    obj_ready.cache = TombstoneCache([("ready", 2)])
    obj_ready.ready = True
    owner_ready = Owner(0, 1)
    owner_ready.slots[0] = (obj_ready, 2**64)
    it_ready, tr_ready = owner_ready.new_range_tombstone_iterator_internal(
        [("k", 1)], 1, False, _cmp(), None, 0, 1, 1 << 24, b"\x00" * 8)
    n += check("host null ctrl ready trace without release", tr_ready == [
        "shard_0", "locker_claim", "ready_ctor_b"])
    n += check("host null ctrl ready normalization",
               it_ready["shared_ptr"][1] is None
               and it_ready["cache"] is obj_ready.cache)

    obj_present = SlotObject()
    obj_present.cache = TombstoneCache([("present", 3)])
    owner_present = Owner(0, 1)
    owner_present.slots[0] = (obj_present, None)
    it_present, tr_present = owner_present.new_range_tombstone_iterator_internal(
        [("k", 1)], 1, False, _cmp(), None, 0, 1, 1 << 24, b"\x00" * 8)
    n += check("host null ctrl present trace without release", tr_present == [
        "shard_0", "locker_claim", "mutex_lock", "cache_present_ctor_b"])
    n += check("host null ctrl present normalization",
               it_present["shared_ptr"][1] is None
               and it_present["cache"] is obj_present.cache
               and obj_present.mutex_locked is False)
    owner_nq2 = Owner(0, 1)
    slot_nq = SlotObject()
    slot_nq.cache = 2**64
    owner_nq2.slots[0] = (slot_nq, CountedBase())
    it_h2, tr_h2 = owner_nq2.new_range_tombstone_iterator_internal(
        [("k", 1)], 1, False, _cmp(), None, 0, 1, 1 << 24, b"\x00" * 8)
    n += check("host null qword slot cache lazy-builds",
               "install_cache" in tr_h2
               and "cache_present_ctor_b" not in tr_h2
               and it_h2["cache"] is not None)

    reads = []

    # The model reads stored fields through _field, not getattr.
    read_field = release_tree.__globals__["_field"]

    def traced_field(node, field, *args):
        if field in ("child", "sibling"):
            reads.append((node.name, field))
        return read_field(node, field, *args)

    parent = TreeNode("parent", TreeNode("leaf"), TreeNode("right"))
    with mock.patch.dict(release_tree.__globals__, {"_field": traced_field}):
        released = release_tree(parent)
    n += check("release_tree reads sibling once after child release",
               released == ["leaf", "parent", "right"]
               and reads == [("parent", "child"), ("leaf", "child"),
                             ("leaf", "sibling"), ("parent", "sibling"),
                             ("right", "child"), ("right", "sibling")])

    class RedirectOnFree(list):
        def append(self, name):
            if name == "leaf":
                root.sibling = TreeNode("fresh")
            elif name == "root":
                root.sibling = TreeNode("late")
            super().append(name)

    root = TreeNode("root", TreeNode("leaf"), TreeNode("old"))
    n += check("release_tree reads sibling after child but before current delete",
               release_tree(root, RedirectOnFree()) == ["leaf", "root", "fresh"])

    # Deleted modelled fields refuse with ValueError before any
    # node is freed, cleanup runs, or a refcount is bumped.
    def _refused(fn):
        try:
            fn()
        except ValueError:
            return True
        return False

    _root = TreeNode("root", TreeNode("leaf"), TreeNode("right"))
    del _root.sibling
    _freed = []
    n += check("deleted sibling refused before freeing",
               _refused(lambda: release_tree(_root, _freed))
               and _freed == [])
    _cache = TombstoneCache([("k", 1)])
    _cache.flag_b8 = 1
    _cache.cleanable.add("fn", 1, 2)
    _head = _cache.cleanable.head
    del _cache.list80
    n += check("deleted list80 refused before cleanup",
               _refused(lambda: teardown_cache(_cache))
               and _cache.cleanable.head is _head
               and _cache.flag_b8 == 1)
    _obj = SlotObject()
    del _obj.cache
    _ctrl = CountedBase()
    _cmp2 = {"plus8": "cmp+8"}
    n += check("deleted ptr.cache refused before add_ref",
               _refused(lambda: iterator_from_cache(
                   (_obj, _ctrl), _cmp2, 1, None, 0))
               and _ctrl.use == 1)
    _seed = ThreadSeed(b"tid-bytes")
    del _seed._cached
    n += check("deleted seed cache refused",
               _refused(_seed.pointer))

    def _spaced(raw):
        out = bytearray()
        for byte in raw:
            out += bytes([byte, 0xEE])
        return memoryview(bytes(out))[::2]
    for _raw in (b"12345678",):
        for _view in (_spaced(_raw), memoryview(_raw)[::-1],
                      memoryview(bytearray(_raw * 2)).cast(
                          "B", (2, len(_raw)))):
            n += check("strided tid refused",
                       _refused(lambda v=_view: ThreadSeed(v)))
        n += check("contiguous tid view seeds identically",
                   ThreadSeed(memoryview(_raw)).pointer()
                   == ThreadSeed(_raw).pointer())

    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # before any node is freed, cleanup runs, or a refcount
    # is bumped.
    class _Resp(str):
        pass

    def _respell(obj, field):
        obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

    for _field_name in ("sibling", "name", "child"):
        _root = TreeNode("root", TreeNode("leaf"), TreeNode("right"))
        _respell(_root, _field_name)
        _freed = []
        n += check("respelled %s refused before freeing" % _field_name,
                   _refused(lambda r=_root, f=_freed: release_tree(r, f))
                   and _freed == [])
    _cache = TombstoneCache([("k", 1)])
    _cache.flag_b8 = 1
    _cache.cleanable.add("fn", 1, 2)
    _head = _cache.cleanable.head
    _respell(_cache, "list80")
    n += check("respelled list80 refused before cleanup",
               _refused(lambda: teardown_cache(_cache))
               and _cache.cleanable.head is _head
               and _cache.flag_b8 == 1)
    _cache = TombstoneCache([("k", 1)])
    _cache.flag_b8 = 1
    _cache.cleanable.add("fn", 1, 2)
    _respell(_cache.cleanable, "head")
    n += check("respelled cleanable head refused before cleanup",
               _refused(lambda: teardown_cache(_cache))
               and _cache.flag_b8 == 1)
    _obj = SlotObject()
    _respell(_obj, "cache")
    _ctrl = CountedBase()
    n += check("respelled ptr.cache refused before add_ref",
               _refused(lambda: iterator_from_cache(
                   (_obj, _ctrl), {"plus8": "cmp+8"}, 1, None, 0))
               and _ctrl.use == 1)
    _seed = ThreadSeed(b"tid-bytes")
    _respell(_seed, "_cached")
    n += check("respelled seed cache refused", _refused(_seed.pointer))
    n += check("exact tree still releases in order",
               release_tree(TreeNode(
                   "root", TreeNode("leaf"), TreeNode("right")))
               == ["leaf", "root", "right"])

    # --- Native widths and movups layouts pinned by host-5f0a9c0 & ctor-b-5f315a0.
    # 1) 0x5f0abaf..0x5f0abbd: movzbl 0x31(%rbx),%eax; xor $1,%eax; mov %al,0x5a(%r14)
    #    and mov 0x6c(%rbx),%eax; mov %rax,0x60(%r14) (32->64 zero-extend).
    wide_fields = {"field_10": "o10", "field_31": 0x101, "field_60": "o60",
                   "field_6c": (1 << 32) | 0x42, "field_c58": "oc58",
                   "vtable_slot_90": lambda: "slot90"}
    lst_w = TombstoneList(wide_fields)
    n += check("list field 5a byte-masks field_31 before xor 1",
               lst_w.field_5a == 0)
    wide_fields2 = dict(wide_fields, field_31=0x100, field_6c=-1)
    lst_w2 = TombstoneList(wide_fields2)
    n += check("list field 5a byte-masks 0x100 to 0 then xor 1 -> 1",
               lst_w2.field_5a == 1)
    n += check("list field 60 zero-extends 32-bit field_6c",
               lst_w.field_60 == 0x42 and lst_w2.field_60 == 0xFFFFFFFF)

    # 2) 0x5f0ac2d: cmpb $0x0,0xb8(%r13) tests only the low byte of flag_b8.
    cache_b8 = TombstoneCache([("a", 1)])
    cache_b8.flag_b8 = 0x100
    cache_b8_node = cache_b8.cleanable.add("fn-b8", 1, 2)
    steps_b8 = teardown_cache(cache_b8)
    n += check("teardown flag_b8 0x100 skips array_fixup",
               steps_b8 == ["do_cleanup_98", "delete_cache"]
               and cache_b8.cleanable.head is cache_b8_node
               and cache_b8.flag_b8 == 0x100)

    # 3) 0x5f0aab6..0x5f0aabc: movzbl 0x30(%rax),%eax; test %al,%al
    owner_rdy = Owner(0, 1)
    slot_rdy = SlotObject()
    slot_rdy.ready = 0x100
    pre_rdy = TombstoneCache([("r", 1)])
    slot_rdy.cache = pre_rdy
    owner_rdy.slots[0] = (slot_rdy, CountedBase())
    _it_rdy, tr_rdy = owner_rdy.new_range_tombstone_iterator_internal(
        [], 1, False, _cmp(), None, 0, 1, 1 << 24, b"\x00" * 8)
    n += check("host ready 0x100 takes mutex path (low byte 0)",
               "mutex_lock" in tr_rdy and "cache_present_ctor_b" in tr_rdy)

    # 4) 0x5f31675..0x5f3167c: cmpq $0x0,0x8(%rbp) treats 2**64 as empty slice.
    it_b_q0 = iterator_from_cache(shared, cmp, 1, {"plus8": 1 << 64}, 0)
    n += check("ctorB slice plus8=2**64 normalized to None",
               it_b_q0["field_80"] is None)

    # 5) 0x5f3143c/0x5f31440 (ctor A) and 0x5f315ff/0x5f31608 (ctor B):
    #    movups %xmm0,0x48(%rbx) zeroes +0x48 AND +0x50; ctor A zeroes +0x58/+0x60;
    #    ctor B copies shared_ptr (ptr, ctrl) to +0x58/+0x60.
    n += check("ctorA movups zeroed +0x48/+0x50/+0x58/+0x60",
               it_a["field_48"] == 0 and it_a["field_50"] == 0
               and it_a["field_58"] == 0 and it_a["field_60"] == 0)
    n += check("ctorB movups zeroed +0x48/+0x50 and stored shared_ptr at +0x58/+0x60",
               it_b["field_48"] == 0 and it_b["field_50"] == 0
               and it_b["field_58"] is obj and it_b["field_60"] is ctrl_b)

    # 0x5f3758a / 0x5f376fb: add %reg,0xe0(%r14) is a 64-bit add.
    n += check("cache +0xe0 total size wraps mod 2**64",
               TombstoneCache([(b"a", (1 << 64) - 1),
                               (b"b", 3)]).total_size_e0 == 2)

    # Deep child/sibling chains release in full: the recursive
    # walk raised RecursionError a few hundred nodes in.
    _deep = None
    for _i in range(2000):
        _deep = TreeNode(_i, child=_deep)
    n += check("release_tree deep child chain",
               release_tree(_deep) == list(range(2000)))
    _deep = None
    for _i in reversed(range(2000)):
        _deep = TreeNode(_i, sibling=_deep)
    n += check("release_tree deep sibling chain",
               release_tree(_deep) == list(range(2000)))

    print("all %d tests passed" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
