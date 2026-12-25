"""Tests for the node #115 outer allocation model (window 0x5f11c40).

Run under pytest when available, or plain python3 (the __main__
runner below) — pytest is not installed on the author's VM.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from allocate_115 import (  # noqa: E402
    Allocator,
    Shard,
    current_carve,
    entry_route,
    fallback_decision,
    grow_size,
    refill_route,
    shard_bump,
    shard_index,
)


def test_entry_route():
    # TLS path needs (field40 >> 2) >= size; no quantum argument here.
    assert entry_route(400, 100) == "tls"
    assert entry_route(400, 101) == "global"  # 400 >> 2 == 100 < 101
    assert entry_route(400, 99) == "tls"
    assert entry_route(0, 0) == "tls"  # 0 >= 0
    assert entry_route(0, 1) == "global"


def test_shard_index():
    assert shard_index(0b101101, 0) == 0  # shift 0: mask is empty
    assert shard_index(0b101101, 1) == 1
    assert shard_index(0b101101, 3) == 0b101
    assert shard_index(0b101101, 6) == 0b101101
    assert shard_index(0b101101, 64) == 0  # CL masking: 64 & 63 == 0
    assert shard_index(0b101101, 65) == 1  # 65 & 63 == 1
    assert shard_index(0, 6) == 0  # cpuid zero selects shard 0


def test_grow_size():
    # F = 400: F >> 1 == 200, 2 * F == 800. Literal rule from the
    # mov/shr/cmp/cmovb shape: F, then S, then F again — the cmovb
    # only replaces F with S while S < 2 * F.
    assert grow_size(400, 199) == 400
    assert grow_size(400, 200) == 200  # boundary: not < F >> 1
    assert grow_size(400, 799) == 799
    assert grow_size(400, 800) == 400  # boundary: not < 2 * F
    assert grow_size(400, 5000) == 400  # third arm keeps F
    assert grow_size(0, 0) == 0


def test_shard_bump_aligned():
    # Front carve: result is the old cursor, cursor advances.
    assert shard_bump(0x1000, 100, 16) == (0x1000, 0x1010, 84)
    assert shard_bump(0x1000, 16, 16) == (0x1000, 0x1010, 0)  # exact fit
    assert shard_bump(0x1000, 15, 16) is None  # shortfall
    assert shard_bump(0x1000, 100, 0) == (0x1000, 0x1000, 100)  # size 0


def test_shard_bump_unaligned():
    # Back carve: result is the tail, cursor untouched.
    assert shard_bump(0x1000, 100, 7) == (0x1000 + 93, 0x1000, 93)
    assert shard_bump(0x1000, 7, 7) == (0x1000, 0x1000, 0)  # exact fit
    assert shard_bump(0x1000, 6, 7) is None  # shortfall
    # A second unaligned carve continues from the new tail.
    assert shard_bump(0x1000, 93, 5) == (0x1000 + 88, 0x1000, 88)


def test_current_carve():
    # Top carve: result is the new end, both fields shrink.
    assert current_carve(0x2000, 100, 16) == (0x1FF0, 0x1FF0, 84)
    assert current_carve(0x2000, 16, 16) == (0x1FF0, 0x1FF0, 0)
    assert current_carve(0x2000, 15, 16) is None
    assert current_carve(0x2000, 100, 0) == (0x2000, 0x2000, 100)


def test_refill_route():
    base = dict(snapshot_remaining=100, size=16, gate888=7, gate8a8=7,
                gate8d8=9, gate8f8=9, current_remaining=100)
    assert refill_route(**base) == "direct"
    assert refill_route(**{**base, "snapshot_remaining": 15}) == "grow"
    assert refill_route(**{**base, "gate888": 8}) == "grow"
    assert refill_route(**{**base, "gate8d8": 10}) == "grow"
    assert refill_route(**{**base, "current_remaining": 15}) == "slow"


def test_fallback_decision():
    assert fallback_decision(True, False) == 1
    assert fallback_decision(False, True) == 0x23
    assert fallback_decision(False, False) is None


def test_allocate_shard_bump_paths():
    alloc = Allocator(field40=400, shift=2,
                      shards=[Shard(0x1000, 100), Shard(0x2000, 50),
                              Shard(0x3000, 0), Shard(0x4000, 0)])
    assert alloc.allocate(16, cpuid=0) == 0x1000  # aligned front carve
    assert alloc.shards[0].cursor == 0x1010
    assert alloc.shards[0].remaining == 84
    assert alloc.allocate(7, cpuid=0) == 0x1010 + 77  # unaligned tail
    assert alloc.shards[0].cursor == 0x1010  # cursor untouched
    assert alloc.shards[0].remaining == 77
    assert alloc.allocate(8, cpuid=1) == 0x2000  # shard 1
    assert alloc.shards[1].cursor == 0x2008


def test_allocate_global_path():
    alloc = Allocator(field40=60, shift=2, shards=[Shard(0, 0)])
    alloc.cur_end = 0x2000
    alloc.cur_remaining = 100
    alloc.member_940 = 22
    alloc.member_counter = 33
    assert alloc.allocate(16, cpuid=0) == 0x1FF0  # top carve, gate fails
    assert (alloc.cur_end, alloc.cur_remaining) == (0x1FF0, 84)
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (84, 22, 33)
    assert alloc.global_locked is False


def test_allocate_global_slow_arm():
    alloc = Allocator(field40=0, shift=0, shards=[Shard(0, 0)])
    alloc.cur_end = 0x2000
    alloc.cur_remaining = 5
    result = alloc.allocate(16, cpuid=0)
    assert result == 0x10000  # slow stub block
    assert alloc.calls[0] == ("slow", 16)
    assert alloc.global_locked is False


def test_allocate_refill_direct_and_grow():
    alloc = Allocator(field40=400, shift=0, shards=[Shard(0x1000, 10)])
    alloc.snap_remaining = 100
    alloc.gate888 = alloc.gate8a8 = 7
    alloc.gate8d8 = alloc.gate8f8 = 9
    alloc.cur_end = 0x2000
    alloc.cur_remaining = 100
    # Direct: top carve + post-direct, shard untouched.
    assert alloc.allocate(16, cpuid=0) == 0x1FF0
    assert alloc.calls == [("post_direct",)]
    assert (alloc.shards[0].cursor, alloc.shards[0].remaining) == (0x1000, 10)
    # Grow: gates unequal -> fresh block, then bump from it.
    alloc.gate8a8 = 8
    alloc.snap_remaining = 300  # F/2 <= 300 < 2F -> grow = 300
    assert alloc.allocate(16, cpuid=0) == 0x10000  # aligned front carve
    assert alloc.calls[-1] == ("arena", 300)
    assert alloc.shards[0].cursor == 0x10010
    assert alloc.shards[0].remaining == 284


def test_refill_post_direct_refreshes_snapshots():
    # Both direct arms call 0x5f07200 (0x5f12083), whose body
    # 0x5f07204..0x5f07227 copies +0x930/+0x940/+0x918 into
    # +0x958/+0x960/+0x968.
    def build(cur_remaining):
        alloc = Allocator(field40=400, shift=0, shards=[Shard(0x1000, 10)])
        alloc.snap_remaining = 100
        alloc.cur_end = 0x2000
        alloc.cur_remaining = cur_remaining
        alloc.member_940 = 22
        alloc.member_counter = 33
        return alloc

    alloc = build(40)
    assert alloc.allocate(32, cpuid=0) == 0x1FE0
    assert alloc.calls == [("post_direct",)]
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (8, 22, 33)
    # The refreshed +0x958 (8) no longer covers 32, so 0x5f11eda
    # takes the grow arm on the next refill.
    assert alloc.allocate(32, cpuid=0) == 0x10000
    assert alloc.calls == [("post_direct",), ("arena", 400)]

    # Short current block: 0x605d6c0, then the same callee.
    alloc = build(5)
    assert alloc.allocate(16, cpuid=0) == 0x10000
    assert alloc.calls == [("slow", 16), ("arena", 16), ("post_direct",)]
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (5, 22, 33)


def test_allocate_refill_grow_wrap():
    alloc = Allocator(field40=400, shift=0, shards=[Shard(0x1000, 4)])
    alloc.snap_remaining = 0  # 0 < F/2 -> grow = F = 400
    alloc.cur_remaining = 0
    # Unaligned size from the fresh block carves the tail; a grow
    # smaller than the size would wrap, per the literal rule.
    assert alloc.allocate(7, cpuid=0) == 0x10000 + 393
    assert alloc.shards[0].remaining == 393


def test_packet_records_digest():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-allocate-115", "records.json")
    records = json.load(open(packet))
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["windows"]["main"]["start"] == "0x5f11c40"
    assert records["windows"]["main"]["end"] == "0x5f12162"
    assert records["windows"]["main"]["size_bytes"] == 1314


def test_qword_width_inputs():
    # Every compared operand is a qword (cmp/jb, cmp/jae unsigned):
    # values are read at 64-bit width, as grow_size already does.
    m = 1 << 64
    assert entry_route(400, -1) == "global"  # size qword is 2^64-1
    assert entry_route(-400, 16) == "tls"  # shr is logical
    assert entry_route(400, m + 16) == "tls"  # size qword is 16
    assert shard_bump(0x1000, m + 5, 16) is None  # remaining is 5
    assert shard_bump(0x1000, 100, -8) is None  # size qword huge
    assert shard_bump(0x1000, 100, m + 16) == (0x1000, 0x1010, 84)
    assert current_carve(0x2000, m + 5, 16) is None
    assert current_carve(0x2000, 100, m + 16) == (0x1FF0, 0x1FF0, 84)
    base = dict(snapshot_remaining=100, size=16, gate888=7, gate8a8=7,
                gate8d8=9, gate8f8=9, current_remaining=100)
    assert refill_route(**{**base, "snapshot_remaining": m + 5}) == "grow"
    assert refill_route(**{**base, "gate888": m + 7}) == "direct"
    assert refill_route(**{**base, "current_remaining": m + 5}) == "slow"

def test_native_width_exactness():
    for make in (lambda: shard_index(True, 3),
                 lambda: shard_index(7, 3.0),
                 lambda: entry_route(True, 8),
                 lambda: grow_size(64, 1.0),
                 lambda: shard_bump(0x1000, True, 8),
                 lambda: current_carve(0x1000, 64, True),
                 lambda: refill_route(100, True, 7, 7, 9, 9, 100),
                 lambda: Allocator(field40=400).allocate(True)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bool/float spelling")
    assert shard_index(0b101101, 0x100 | 3) == 0b101
    # A malformed stored field refuses without leaving the global
    # lock taken, on both the global and refill arms.
    alloc = Allocator(field40=0)
    alloc.cur_end = True
    try:
        alloc.allocate(8)
    except ValueError:
        pass
    else:
        raise AssertionError("bool cur_end accepted")
    assert alloc.global_locked is False
    alloc = Allocator(field40=400, shift=0,
                      shards=[Shard(cursor=0x1000, remaining=0)])
    alloc.gate888 = True
    try:
        # cpuid 0 with shard-0 remaining 0 never reads the gates
        # (0x5f11cbc -> 0x5f11fe8), so reach the refill arm via cpuid 1.
        alloc.allocate(8, cpuid=1)
    except ValueError:
        pass
    else:
        raise AssertionError("bool gate accepted")
    assert alloc.global_locked is False


def test_post_callee_snapshot_refresh():
    # Global slow arm (0x5f11e39..0x5f11dd8): snapshots +0x958/+0x960/+0x968
    # must reload member fields +0x930/+0x940/+0x918 AFTER slow_allocate() returns.
    alloc = Allocator(field40=0, shift=0, shards=[Shard(0, 0)])
    alloc.cur_remaining = 5
    alloc.member_940 = 10
    alloc.member_counter = 20

    def slow_mutate(size):
        alloc.cur_remaining = 4096
        alloc.member_940 = 99
        alloc.member_counter = 77
        return 0x20000

    alloc.slow_allocate = slow_mutate
    assert alloc.allocate(16, cpuid=0) == 0x20000
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (4096, 99, 77)
    assert alloc.global_locked is False

    # Shard grow arm (0x5f11f0e..0x5f11f3a): snapshots +0x958/+0x960/+0x968
    # must reload member fields +0x930/+0x940/+0x918 AFTER arena_allocate() returns.
    alloc2 = Allocator(field40=400, shift=0, shards=[Shard(0x1000, 4)])
    alloc2.snap_remaining = 0
    alloc2.cur_remaining = 11
    alloc2.member_940 = 22
    alloc2.member_counter = 33

    def arena_mutate(size):
        alloc2.cur_remaining = 8192
        alloc2.member_940 = 555
        alloc2.member_counter = 666
        return 0x30000

    alloc2.arena_allocate = arena_mutate
    assert alloc2.allocate(16, cpuid=0) == 0x30000
    assert (alloc2.snap_remaining, alloc2.snap_940,
            alloc2.snap_counter) == (8192, 555, 666)
    assert alloc2.global_locked is False


def test_refill_grow_smaller_than_size_wraps():
    # 0x5f11f4d..0x5f11f63 / 0x5f11fc0: grow-refill performs no grow >= size
    # check; remaining wraps mod 2**64 for both aligned and unaligned sizes.
    snap = {"field40": 16, "snap_remaining": 0, "cur_end": 0,
            "cur_remaining": 0, "member_940": 0, "member_counter": 0}
    alloc = Allocator(field40=16, shift=0, shards=[Shard(0x1000, 0)])
    alloc.next_block = 0x50000
    res_aligned = alloc._refill_locked("grow", 24, alloc.shards[0], snap)
    assert res_aligned == 0x50000
    assert alloc.shards[0].cursor == 0x50018
    assert alloc.shards[0].remaining == (16 - 24) & ((1 << 64) - 1)

    alloc2 = Allocator(field40=16, shift=0, shards=[Shard(0x1000, 0)])
    alloc2.next_block = 0x60000
    res_unaligned = alloc2._refill_locked("grow", 25, alloc2.shards[0], snap)
    expected_rem = (16 - 25) & ((1 << 64) - 1)
    assert alloc2.shards[0].cursor == 0x60000
    assert alloc2.shards[0].remaining == expected_rem
    assert res_unaligned == (0x60000 + expected_rem) & ((1 << 64) - 1)


def _fallback_alloc(remaining):
    alloc = Allocator(field40=400, shift=2,
                      shards=[Shard(0x1000, remaining), Shard(0x3000, 0),
                              Shard(0x4000, 0), Shard(0x5000, 0)])
    alloc.cur_end = 0x2000
    alloc.cur_remaining = 100
    alloc.member_940 = 22
    alloc.member_counter = 33
    return alloc


def test_cpuid_zero_empty_shard0_takes_global_path():
    # 0x5f11cb0..0x5f11cbc -> 0x5f11fe8 -> 0x5f120aa -> 0x5f11d8c:
    # top carve plus snapshot refresh; no arena call, shard untouched.
    for size, want in ((16, 0x1FF0), (7, 0x1FF9), (0, 0x2000)):
        alloc = _fallback_alloc(0)
        assert alloc.allocate(size, cpuid=0) == want
        assert alloc.calls == []
        assert (alloc.cur_end, alloc.cur_remaining) == (want, 100 - size)
        assert (alloc.snap_remaining, alloc.snap_940,
                alloc.snap_counter) == (100 - size, 22, 33)
        assert (alloc.shards[0].cursor, alloc.shards[0].remaining) == (0x1000, 0)
        assert alloc.global_locked is False


def test_cpuid_zero_empty_shard0_global_slow_arm():
    # Short current block: 0x5f11d9b -> 0x5f11e30 (0x605d6c0), with no
    # post-direct callee even when the refill gates would all pass.
    alloc = _fallback_alloc(0)
    alloc.cur_remaining = 5
    alloc.snap_remaining = 100
    assert alloc.allocate(16, cpuid=0) == 0x10000
    assert alloc.calls == [("slow", 16), ("arena", 16)]
    assert alloc.snap_remaining == 5
    assert (alloc.shards[0].cursor, alloc.shards[0].remaining) == (0x1000, 0)


def test_fallback_needs_both_cpuid_zero_and_empty_shard0():
    # Short but nonzero shard-0 remaining falls through at 0x5f11cbc.
    alloc = _fallback_alloc(4)
    assert alloc.allocate(16, cpuid=0) == 0x10000
    assert alloc.calls == [("arena", 400)]
    assert (alloc.shards[0].cursor, alloc.shards[0].remaining) == (0x10010, 384)
    # Nonzero cpuid skips the check (0x5f11cb3), even when it masks to
    # shard 0 (cpuid 4, shift 2).
    for cpuid, index in ((1, 1), (4, 0)):
        alloc = _fallback_alloc(0)
        assert alloc.allocate(16, cpuid=cpuid) == 0x10000
        assert alloc.calls == [("arena", 400)]
        assert alloc.shards[index].remaining == 384
        assert (alloc.cur_end, alloc.cur_remaining) == (0x2000, 100)


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print("PASS", fn.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))

def test_fallback_and_shard_slots_exact():
    for bad in ("false", 1, 0.0, []):
        try:
            fallback_decision(bad, False)
        except ValueError:
            pass
        else:
            raise AssertionError("inexact fallback spelling accepted")
    assert fallback_decision(True, "unread") == 1  # flag unread on null arm
    try:
        Allocator(field40=400, shift=0, shards=[]).allocate(8)
    except ValueError:
        pass
    else:
        raise AssertionError("missing shard accepted")
    alloc = Allocator(field40=400, shift=0, shards=[Shard(0x1000, 0)])
    alloc.calls = ()
    try:
        alloc.allocate(16)
    except ValueError:
        pass
    else:
        raise AssertionError("malformed calls accepted")
    assert alloc.next_block == 0x10000  # refused before the block cursor moved


def test_refill_uses_one_snapshot_of_cur_remaining():
    # The route is decided from cur_remaining=100 (direct arm);
    # the locked refill must carve from that same snapshot, not
    # re-read a field that now reads 0 -- the re-read made
    # current_carve return None and its unpack raise TypeError
    # after the lock was taken.
    class ChangingAllocator(Allocator):
        @property
        def cur_remaining(self):
            reads = self.__dict__.get("_reads")
            if reads:
                return reads.pop(0)
            return self.__dict__.get("_stored", 0)

        @cur_remaining.setter
        def cur_remaining(self, value):
            self.__dict__["_stored"] = value

    alloc = ChangingAllocator(field40=400, shift=0,
                              shards=[Shard(0x1000, 10)])
    alloc.snap_remaining = 100
    alloc.gate888 = alloc.gate8a8 = 7
    alloc.gate8d8 = alloc.gate8f8 = 9
    alloc.cur_end = 0x2000
    alloc.__dict__["_reads"] = [100, 0]
    assert alloc.allocate(16, cpuid=0) == 0x1FF0
    assert alloc.__dict__["_stored"] == 84
    assert alloc.calls == [("post_direct",)]
    assert alloc.global_locked is False
