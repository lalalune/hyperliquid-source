"""Tests for the node #115 shard allocation model (window 0x5f117a0).

Run under pytest when available, or plain python3 (the __main__
runner below) — pytest is not installed on the author's VM.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from bole_rate115 import load_image  # noqa: E402
from shard_allocate_115 import (  # noqa: E402
    MASK64,
    Shard,
    ShardAllocator,
    Terminate,
    bump_allocate,
    entry_route,
    fallback_decision,
    grow_size,
    round_up8,
    shard_index,
)


def test_round_up8():
    assert round_up8(0) == 0  # sub wraps, or fills, add wraps
    assert round_up8(1) == 8
    assert round_up8(8) == 8
    assert round_up8(9) == 16
    assert round_up8(15) == 16
    assert round_up8(16) == 16
    assert round_up8(17) == 24


def test_entry_route():
    # TLS path needs (field40 >> 2) >= size AND quantum == 0.
    assert entry_route(400, 100, 0) == "tls"
    assert entry_route(400, 101, 0) == "global"  # 400 >> 2 == 100 < 101
    assert entry_route(400, 100, 8) == "global"  # quantum nonzero
    assert entry_route(400, 99, 0) == "tls"
    assert entry_route(0, 0, 0) == "tls"  # 0 >= 0 with quantum 0


def test_shard_index():
    assert shard_index(0b101101, 0) == 0  # shift 0: mask is empty
    assert shard_index(0b101101, 1) == 1
    assert shard_index(0b101101, 3) == 0b101
    assert shard_index(0b101101, 6) == 0b101101
    assert shard_index(0b101101, 64) == 0  # CL masking: 64 & 63 == 0
    assert shard_index(0b101101, 65) == 1  # 65 & 63 == 1


def test_grow_size():
    # F = 400: F >> 1 == 200, 2 * F == 800.
    # 0x5f11a30..0x5f11a46: cmovb only replaces F with S while S < 2 * F;
    # when S >= 2 * F, r15 stays F (not 2 * F).
    assert grow_size(400, 199) == 400
    assert grow_size(400, 200) == 200  # boundary: not < F >> 1
    assert grow_size(400, 799) == 799
    assert grow_size(400, 800) == 400  # boundary: not < 2 * F -> keeps F
    assert grow_size(400, 5000) == 400
    assert grow_size(0, 0) == 0


def test_bump_allocate():
    assert bump_allocate(1000, 64, 64) == (1000, 1064, 0)  # exact fit
    assert bump_allocate(1000, 63, 64) is None  # one short
    assert bump_allocate(1000, 0, 0) == (1000, 1000, 0)


def test_shard_bump_end_to_end():
    shard = Shard(cursor=5000, remaining=128, locked=True)
    assert shard.bump(64) == 5000
    assert (shard.cursor, shard.remaining, shard.locked) == (5064, 64, False)


def test_refill_grow_and_bump():
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 100  # < size 128: grow arm, not direct
    alloc.member_remaining = 900
    shard = Shard(cursor=7000, remaining=16, locked=True)
    calls = []
    alloc.arena_allocate = lambda *a: (calls.append(a), 0x8000)[1]
    result = alloc.allocate_shard(shard, 128, logger=None)
    # grow: snap 100 < 200 == F >> 1, so g == F == 400.
    assert result == 0x8000
    assert shard.cursor == 0x8000 + 128
    assert shard.remaining == 400 - 128
    assert alloc.snap_remaining == 900  # refreshed from member field
    assert alloc.global_locked is False
    assert shard.locked is False


def test_refill_direct_path_gate_equal():
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512  # covers size
    alloc.gate_a = alloc.gate_b = 0x42
    seen = []
    alloc.post_direct = lambda obj: seen.append("post")
    alloc.arena_allocate = lambda *a: 0x9000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    result = alloc.allocate_shard(shard, 128, logger="log")
    assert result == 0x9000
    assert seen == ["post"]
    # Direct path leaves the shard cursor/remaining untouched.
    assert (shard.cursor, shard.remaining) == (7000, 16)
    assert shard.locked is False


def test_refill_direct_path_snapshot_stores():
    # 0x5f11b70 calls 0x5f07200, whose body 0x5f07204..0x5f07227
    # copies +0x930/+0x940/+0x918 into +0x958/+0x960/+0x968.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512

    def arena(*a):
        alloc.member_remaining = 64
        alloc.member_940, alloc.member_counter = 22, 33
        return 0x9000
    alloc.arena_allocate = arena
    shard = Shard(cursor=7000, remaining=16, locked=True)
    assert alloc.allocate_shard(shard, 128, logger=None) == 0x9000
    assert alloc.calls == [("arena", 0x60, 128, 0, None), ("post_direct",)]
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (64, 22, 33)
    # The refreshed +0x958 (64) sends the next refill to grow.
    shard.locked = True
    assert alloc.allocate_shard(shard, 128, logger=None) == 0x9000
    assert alloc.calls[-1] == ("arena", 0x60, 400, 0, 0)

    # 0x5f11b55..0x5f11b70 holds no +0x958 store of its own: a value
    # the arena callee leaves there reaches the post-direct callee.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512

    def arena_snap(*a):
        alloc.snap_remaining = 77
        return 0x9000
    alloc.arena_allocate = arena_snap
    seen = []
    alloc.post_direct = lambda obj: seen.append(obj.snap_remaining)
    shard = Shard(cursor=7000, remaining=16, locked=True)
    assert alloc.allocate_shard(shard, 128, logger=None) == 0x9000
    assert seen == [77] and alloc.snap_remaining == 77


def test_refill_direct_path_gate_unequal_goes_grow():
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a, alloc.gate_b = 1, 2
    alloc.arena_allocate = lambda *a: 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    result = alloc.allocate_shard(shard, 128, logger=None)
    # grow: snap 512 in [200, 800), so g == snap == 512.
    assert result == 0x8000
    assert shard.remaining == 512 - 128


def test_refill_direct_path_second_gate_unequal_goes_grow():
    # 0x5f11b41..0x5f11b4f: direct path also requires *(this+0x8d8) == *(this+0x8f8).
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a = alloc.gate_b = 0x42
    alloc.gate_c, alloc.gate_d = 3, 4  # second gate pair unequal -> grow arm
    seen = []
    alloc.post_direct = lambda obj: seen.append("post")
    alloc.arena_allocate = lambda *a: 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    result = alloc.allocate_shard(shard, 128, logger="log")
    assert result == 0x8000
    assert seen == []
    assert alloc.calls == [("arena", 0x60, 512, 0, 0)]
    assert shard.cursor == 0x8000 + 128
    assert shard.remaining == 512 - 128
    assert shard.locked is False


def test_refill_grow_smaller_than_size_wraps_literally():
    alloc = ShardAllocator(field40=64, shards=[])
    alloc.snap_remaining = 1000  # >= 2 * F, so g == F == 64 < size 200
    alloc.gate_a, alloc.gate_b = 1, 2  # unequal: grow, not direct
    alloc.arena_allocate = lambda *a: 0x8000
    shard = Shard(cursor=0, remaining=0, locked=True)
    result = alloc.allocate_shard(shard, 200, logger=None)
    assert result == 0x8000
    assert shard.remaining == (64 - 200) & MASK64  # literal wrap


def test_global_path_snapshots_and_unlocks():
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.member_remaining, alloc.member_940, alloc.member_counter = 11, 22, 33
    alloc.arena_allocate = lambda *a: 0x7777
    result = alloc.allocate_global(64, 0, logger="log")
    assert result == 0x7777
    assert (alloc.snap_remaining, alloc.snap_940, alloc.snap_counter) == (11, 22, 33)
    assert alloc.global_locked is False


def test_fallback_decision():
    assert fallback_decision(True, False) == 1
    assert fallback_decision(False, True) == 0x23
    assert fallback_decision(False, False) is None


def test_packet_records_digest():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-shard-allocate-115", "records.json")
    records = json.load(open(packet))
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["windows"]["main"]["start"] == "0x5f117a0"
    assert records["windows"]["main"]["end"] == "0x5f11c38"


def test_native_width_exactness():
    for make in (lambda: round_up8(True),
                 lambda: entry_route(True, 8, 0),
                 lambda: entry_route(64, 8, 0.0),
                 lambda: shard_index(True, 3),
                 lambda: shard_index(7, 3.0),
                 lambda: grow_size(True, 0),
                 lambda: bump_allocate(0x1000, True, 8)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bool/float spelling")
    # Wide field40 wraps: 2**64+64 reads as 64, so the TLS gate
    # compares 16 >= rounded.
    assert entry_route((1 << 64) + 64, 16, 0) == "tls"
    assert grow_size(1 << 63, (1 << 64) - 1) == (1 << 63)
    # Global path exact-reads the arena result before recording it.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.arena_allocate = lambda *a: True
    try:
        alloc.allocate_global(64, 0, logger=None)
    except ValueError:
        pass
    else:
        raise AssertionError("bool arena result accepted globally")
    assert alloc.calls == [] and alloc.global_locked is False
    alloc.arena_allocate = lambda *a: (1 << 64) | 0x7777
    assert alloc.allocate_global(64, 0, logger=None) == 0x7777
    # A raising allocator leaves snapshot/gate fields as spelled.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = (1 << 64) + 100
    alloc.gate_a = (1 << 64) + 5
    alloc.gate_b = 5
    def boom(*a):
        raise RuntimeError("arena down")
    alloc.arena_allocate = boom
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except RuntimeError:
        pass
    else:
        raise AssertionError("raising allocator swallowed")
    assert alloc.snap_remaining == (1 << 64) + 100
    assert alloc.gate_a == (1 << 64) + 5 and alloc.gate_b == 5
    assert alloc.global_locked is False



def test_refill_exception_releases_shard_lock():
    # Grow arm: a raising arena allocator clears the global lock
    # (already pinned) and must also release the shard lock, per
    # the cleanup landing pads in the module docstring.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 100  # grow arm, not direct
    def boom(*a):
        raise RuntimeError("arena down")
    alloc.arena_allocate = boom
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except RuntimeError:
        pass
    else:
        raise AssertionError("raising allocator swallowed")
    assert alloc.global_locked is False
    assert shard.locked is False
    assert (shard.cursor, shard.remaining) == (7000, 16)
    # Direct arm: the allocation at 0x5f11b63 has the same cleanup.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a = alloc.gate_b = 0x42
    alloc.arena_allocate = boom
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except RuntimeError:
        pass
    else:
        raise AssertionError("raising allocator swallowed")
    assert alloc.global_locked is False
    assert shard.locked is False
    # 0x5f11b70 has no call-site entry: no cleanup runs.
    alloc.arena_allocate = lambda *a: 0x9000
    def boom_post(obj):
        raise RuntimeError("post down")
    alloc.post_direct = boom_post
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except Terminate:
        pass
    else:
        raise AssertionError("post-direct exception unwound")
    assert alloc.global_locked is True
    assert shard.locked is True


def test_target_call_sites():
    im = load_image()
    pos = im.offset(0x414bf8)

    def uleb():
        nonlocal pos
        value = shift = 0
        while True:
            byte = im.blob[pos]
            pos += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    # No landing-pad base or type table, ULEB128 call sites.
    assert im.blob[pos:pos + 3] == bytes.fromhex("ffff01")
    pos += 3
    size = uleb()
    end = pos + size
    sites = []
    while pos < end:
        start, length, pad, action = (uleb() for _ in range(4))
        sites.append((0x5f117a0 + start, 0x5f117a0 + start + length,
                      pad and 0x5f117a0 + pad, action))
    assert pos == end
    assert sites == [
        (0x5f11864, 0x5f11869, 0x5f11c12, 0),
        (0x5f118d2, 0x5f118d7, 0, 0),
        (0x5f11931, 0x5f11936, 0x5f11c1b, 0),
        (0x5f11a55, 0x5f11b68, 0x5f11c24, 0),
        (0x5f11bf3, 0x5f11bf8, 0x5f11c12, 0),
        (0x5f11c0d, 0x5f11c12, 0x5f11c1b, 0),
        (0x5f11c33, 0x5f11c38, 0, 0)]
    assert not any(a <= 0x5f11b70 < b for a, b, _, _ in sites)


def test_fallback_lock_and_callee_shapes_exact():
    # Truthiness must not throw either fallback system_error;
    # the flag stays unread on the null-slot arm.
    assert fallback_decision(True, "unread") == 1
    assert fallback_decision(False, True) == 0x23
    assert fallback_decision(False, False) is None
    for bad in (lambda: fallback_decision(1, False),
                lambda: fallback_decision("null", False),
                lambda: fallback_decision(False, 1),
                lambda: fallback_decision(False, [])):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("truthiness fallback accepted")
    # A truthy lock spelling is not the held lock byte, on the
    # direct bump or the allocator entry, and is left as spelled.
    shard = Shard(cursor=7000, remaining=128, locked=1)
    for make in (lambda: shard.bump(64),
                 lambda: ShardAllocator().allocate_shard(
                     shard, 64, logger=None)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("truthy lock byte accepted")
    assert shard.locked == 1 and shard.cursor == 7000
    # Only None defaults a callee: a falsy callable is kept, a
    # non-callable refuses before any allocation is recorded.
    class Falsy:
        def __bool__(self):
            return False
        def __call__(self, *a):
            return 0x1234
    alloc = ShardAllocator(arena_allocate=Falsy())
    assert alloc.allocate_global(64, 0, logger=None) == 0x1234
    for bad in (0, 42):
        alloc = ShardAllocator(arena_allocate=bad)
        try:
            alloc.allocate_global(64, 0, logger=None)
        except ValueError:
            pass
        else:
            raise AssertionError("non-callable arena accepted")
        assert alloc.calls == [] and alloc.global_locked is False
    # A non-callable post-direct callee refuses on the direct
    # refill arm before the arena allocation runs.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a = alloc.gate_b = 0x42
    alloc.post_direct = 42
    ran = []
    alloc.arena_allocate = lambda *a: ran.append(a) or 0x9000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable post_direct accepted")
    assert ran == [] and alloc.calls == []
    assert alloc.global_locked is False and shard.locked is False


def test_snapshot_member_fields_exact_qwords():
    # Snapshot copies are qword-to-qword: bool/float/string and
    # int-subclass member spellings refuse before the arena
    # allocation runs, on both the global and grow arms, leaving
    # snapshots, calls and locks untouched; wide values mask.
    class Sub(int):
        pass
    for field in ("member_remaining", "member_940", "member_counter"):
        for bad in (True, 1.5, "11", Sub(11)):
            alloc = ShardAllocator(field40=400, shards=[])
            alloc.member_remaining, alloc.member_940 = 11, 22
            alloc.member_counter = 33
            setattr(alloc, field, bad)
            ran = []
            alloc.arena_allocate = lambda *a: ran.append(a) or 0x7777
            try:
                alloc.allocate_global(64, 0, logger=None)
            except ValueError:
                pass
            else:
                raise AssertionError("bad member spelling accepted")
            assert ran == [] and alloc.calls == []
            assert alloc.global_locked is False
            assert (alloc.snap_remaining, alloc.snap_940,
                    alloc.snap_counter) == (0, 0, 0)
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.member_remaining = (1 << 64) + 11
    alloc.member_940, alloc.member_counter = 22, 33
    alloc.arena_allocate = lambda *a: 0x7777
    assert alloc.allocate_global(64, 0, logger=None) == 0x7777
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (11, 22, 33)
    # Grow arm: bad member counter refuses before allocation.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 100  # grow arm, not direct
    alloc.member_counter = True
    ran = []
    alloc.arena_allocate = lambda *a: ran.append(a) or 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except ValueError:
        pass
    else:
        raise AssertionError("bad member counter accepted on grow")
    assert ran == [] and alloc.calls == []
    assert alloc.global_locked is False
    assert (shard.cursor, shard.remaining) == (7000, 16)
    # A callee rewriting a member field to a bad spelling is
    # caught by the post-allocation refresh, atomically, with
    # the global lock cleared.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.member_remaining, alloc.member_940 = 11, 22
    alloc.member_counter = 33
    def mutate(*a):
        alloc.member_remaining = 99
        alloc.member_940 = True
        return 0x7777
    alloc.arena_allocate = mutate
    try:
        alloc.allocate_global(64, 0, logger=None)
    except ValueError:
        pass
    else:
        raise AssertionError("callee-mutated member accepted")
    assert alloc.global_locked is False
    assert (alloc.snap_remaining, alloc.snap_940,
            alloc.snap_counter) == (0, 0, 0)


def test_refill_gate_shortcircuit_and_prelock_field40():
    # 0x5f11a17: snap_remaining < size jumps straight to grow (0x5f11a30)
    # without reading +0x888/+0x8a8/+0x8d8/+0x8f8.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 64
    alloc.gate_a = "unread"
    alloc.gate_c = "unread"
    alloc.arena_allocate = lambda *a: 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    assert alloc.allocate_shard(shard, 128, logger=None) == 0x8000
    assert alloc.gate_a == "unread" and alloc.gate_c == "unread"
    assert shard.cursor == 0x8000 + 128 and shard.remaining == 400 - 128

    # 0x5f11a2a: when gate_a != gate_b, +0x8d8/+0x8f8 are never read.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a, alloc.gate_b = 1, 2
    alloc.gate_c = "unread"
    alloc.arena_allocate = lambda *a: 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    assert alloc.allocate_shard(shard, 128, logger=None) == 0x8000
    assert alloc.gate_c == "unread"
    assert shard.remaining == 512 - 128

    # The arena callee pushes a block (+0x8a8 store at 0x605d40f): neither
    # refill arm writes the gate fields it read back over that value.
    for gate_d in (0, 1):  # equal second pair: direct; unequal: grow
        alloc = ShardAllocator(field40=400, shards=[])
        alloc.snap_remaining = 512
        alloc.gate_d = gate_d

        def push_block(*a, alloc=alloc):
            alloc.gate_b = 8
            return 0x8000
        alloc.arena_allocate = push_block
        shard = Shard(cursor=7000, remaining=16, locked=True)
        assert alloc.allocate_shard(shard, 128, logger=None) == 0x8000
        assert (alloc.gate_a, alloc.gate_b) == (0, 8)

    # Grow arm validates field40 before acquiring global_locked / calling arena.
    alloc = ShardAllocator(field40=True, shards=[])
    alloc.snap_remaining = 64
    ran = []
    alloc.arena_allocate = lambda *a: ran.append(a) or 0x8000
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except ValueError:
        pass
    else:
        raise AssertionError("bad field40 accepted on grow")
    assert ran == [] and alloc.calls == [] and alloc.global_locked is False



def test_base_exception_unwinds_release_both_locks():
    # The cleanup pads modelled with `except Exception` skipped
    # BaseException unwinds: an arena callee raising
    # KeyboardInterrupt/SystemExit left the global (and shard)
    # lock held for good. Every pad now runs on BaseException,
    # while Terminate from the post-direct callee still bypasses
    # cleanup entirely.
    for error in (KeyboardInterrupt(), SystemExit(3)):
        def boom(*a, error=error):
            raise error
        alloc = ShardAllocator(field40=400, shards=[])
        alloc.arena_allocate = boom
        try:
            alloc.allocate_global(64, 0, logger=None)
        except BaseException as exc:
            assert exc is error
        else:
            raise AssertionError("global BaseException swallowed")
        assert alloc.global_locked is False
        for snap in (100, 512):  # grow arm, then direct arm
            alloc = ShardAllocator(field40=400, shards=[])
            alloc.snap_remaining = snap
            alloc.gate_a = alloc.gate_b = 0x42
            alloc.arena_allocate = boom
            shard = Shard(cursor=7000, remaining=16, locked=True)
            try:
                alloc.allocate_shard(shard, 128, logger=None)
            except BaseException as exc:
                assert exc is error
            else:
                raise AssertionError("shard BaseException swallowed")
            assert alloc.global_locked is False
            assert shard.locked is False
            assert (shard.cursor, shard.remaining) == (7000, 16)
    # Post-direct BaseException terminates like any other
    # exception at 0x5f11b70: no cleanup, both locks stay held.
    alloc = ShardAllocator(field40=400, shards=[])
    alloc.snap_remaining = 512
    alloc.gate_a = alloc.gate_b = 0x42
    alloc.arena_allocate = lambda *a: 0x9000
    def boom_post(obj):
        raise KeyboardInterrupt()
    alloc.post_direct = boom_post
    shard = Shard(cursor=7000, remaining=16, locked=True)
    try:
        alloc.allocate_shard(shard, 128, logger=None)
    except Terminate:
        pass
    else:
        raise AssertionError("post-direct BaseException unwound")
    assert alloc.global_locked is True
    assert shard.locked is True


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print("PASS", fn.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
