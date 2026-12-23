"""Tests for node #115 arena grow (tools/arena_grow_115).

pytest-style with a plain-python __main__ runner (pytest is not
installed on this VM).  Every test drives the model end to end:
inputs through the window to observable outputs (returned region
address, deque/map/iterator state, accumulated counter, hook
call sequence), not only pinned constants.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from arena_grow_115 import (
    DEQUE_MAX_SIZE,
    LENGTH_ERROR_MESSAGE,
    MAP_FAILED,
    MMAP_FLAGS,
    MMAP_PROT,
    NODE_BYTES,
    ArenaGrow,
    BadAlloc,
    BadArrayNewLength,
    Hooks,
    LengthError,
    NotifyTracker,
)
import arena_grow_115 as tool

MAP_ADDR = 0x80000
REGION = 0x40000000


def make_hooks(fail_mmap=False, fail_new_on=None, wake_raises=False):
    calls = []
    state = {"new_count": 0, "next": 0x50000000}

    def mmap(size, prot, flags):
        calls.append(("mmap", size, prot, flags))
        return MAP_FAILED if fail_mmap else REGION

    def munmap(addr, length):
        calls.append(("munmap", addr, length))

    def operator_new(nbytes):
        state["new_count"] += 1
        calls.append(("new", nbytes))
        if fail_new_on is not None and state["new_count"] == fail_new_on:
            raise BadAlloc("bad_alloc")
        addr = state["next"]
        state["next"] += 0x1000
        return addr

    def operator_delete(addr, nbytes):
        calls.append(("delete", addr, nbytes))

    def wake(head):
        calls.append(("wake", head))
        if wake_raises:
            raise RuntimeError("wake failed")

    hooks = Hooks(mmap=mmap, munmap=munmap, operator_new=operator_new,
                  operator_delete=operator_delete, wake=wake)
    return hooks, calls


def make_arena(hooks, node_counts, map_size=None, start_index=0,
               used=0, notify=None, start_skip=0):
    """Build a deque whose nodes hold the given element counts.

    node_counts[i] = number of descriptors already in node i.
    The start node is start_index; start_skip descriptors of the
    start node are already consumed (start_cur advanced).
    """
    n_nodes = len(node_counts)
    if map_size is None:
        map_size = n_nodes
    chunks = [0x100000 + 0x10000 * i for i in range(max(map_size, n_nodes))]
    slots = [0] * map_size
    for i in range(n_nodes):
        slots[start_index + i] = chunks[i]
    finish_index = start_index + n_nodes - 1
    finish_chunk = chunks[n_nodes - 1]
    start_chunk = chunks[0]
    arena = ArenaGrow(
        hooks, map_address=MAP_ADDR, map_slots=slots,
        start_node_index=start_index,
        start_cur=start_chunk + start_skip * 16,
        start_first=start_chunk, start_last=start_chunk + NODE_BYTES,
        finish_node_index=finish_index,
        finish_cur=finish_chunk + node_counts[-1] * 16,
        finish_first=finish_chunk,
        finish_last=finish_chunk + NODE_BYTES,
        used=used, notify=notify)
    for i in range(n_nodes):
        base = start_skip if i == 0 else 0
        for k in range(base, node_counts[i]):
            arena.chunks.setdefault(chunks[i], {})[k * 16] = (
                0xABC000 + i * 0x100 + k, 0x1000)
    return arena


def test_fast_append_returns_region_and_advances():
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    assert arena.grow(0x2000) == REGION
    assert arena.finish_cur == arena.finish_first + 4 * 16
    assert arena.used == 100 + 0x2000
    assert arena.elements()[-1] == (REGION, 0x2000)
    assert ("mmap", 0x2000, MMAP_PROT, MMAP_FLAGS) in calls
    assert not [c for c in calls if c[0] in ("new", "munmap")]


def test_mmap_failure_returns_zero_untouched():
    hooks, calls = make_hooks(fail_mmap=True)
    arena = make_arena(hooks, [3], used=7)
    before = arena.elements()
    assert arena.grow(0x2000) == 0
    assert arena.used == 7
    assert arena.elements() == before
    assert not [c for c in calls if c[0] == "munmap"]


def test_size_zero_returns_zero_without_mmap():
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3])
    assert arena.grow(0) == 0
    assert calls == []


def test_aux_with_map_slack_installs_fresh_chunk():
    hooks, calls = make_hooks()
    # finish node full but one slot; 4 map slots, finish at index 0
    arena = make_arena(hooks, [31], map_size=4)
    assert arena.grow(0x800) == REGION
    assert ("new", NODE_BYTES) in calls
    assert arena.finish_cur == arena.finish_first  # fresh chunk base
    assert arena.finish_first != 0x100000
    elems = arena.elements()
    assert len(elems) == 32
    assert elems[-1] == (REGION, 0x800)


def test_aux_recenter_moves_nodes_without_map_alloc():
    hooks, calls = make_hooks()
    # 3 nodes (span 2) ending at the map's last slot, map 16:
    # needed 4, 2*4 < 16 -> recenter, no map allocation
    arena = make_arena(hooks, [32, 32, 31], map_size=16, start_index=13)
    old_slots = list(arena.map_slots)
    assert arena.grow(0x800) == REGION
    # no map-sized allocation, only the chunk allocation
    assert [c for c in calls if c[0] == "new"] == [("new", NODE_BYTES)]
    assert not [c for c in calls if c[0] == "delete"]
    # nodes shifted to (16 - 4)//2 = 6
    assert arena.start_node == MAP_ADDR + 6 * 8
    assert arena.map_slots[6] == old_slots[13]
    assert arena.map_slots[8] == old_slots[15]
    assert len(arena.elements()) == 32 + 32 + 32


def test_aux_new_map_doubles_and_frees_old():
    hooks, calls = make_hooks()
    # 1 node, map size 1: needed 2, 2*2 !< 1 -> allocate new map
    arena = make_arena(hooks, [31], map_size=1)
    assert arena.grow(0x800) == REGION
    assert ("new", 32) in calls          # (1 + 1) * 16 bytes
    assert ("delete", MAP_ADDR, 8) in calls
    assert arena.map_size == 4           # 2 * (1 + 1)
    assert arena.start_node == arena.map_address + 8 * 1
    assert len(arena.elements()) == 32


def test_aux_zero_map_size_allocates_three_slots():
    hooks, calls = make_hooks()
    chunk = 0x100000
    # map size field is 0, but the start/finish node slot still
    # physically holds the chunk pointer for the span copy
    arena = ArenaGrow(
        hooks, map_address=MAP_ADDR, map_slots=[chunk],
        map_size_field=0,
        start_node_addr=MAP_ADDR, start_cur=chunk,
        start_first=chunk, start_last=chunk + NODE_BYTES,
        finish_node_addr=MAP_ADDR, finish_cur=chunk + 31 * 16,
        finish_first=chunk, finish_last=chunk + NODE_BYTES)
    arena.chunks[chunk] = {k * 16: (0xABC000 + k, 0x1000)
                           for k in range(31)}
    assert arena.grow(0x800) == REGION
    assert ("new", 0x18) in calls
    assert arena.map_size == 3


def test_length_error_at_deque_max_size():
    hooks, calls = make_hooks()
    chunk = 0x100000
    span = (1 << 54) * 8  # node_span 2^54, (2^54 - 1) * 32 + 31 == max
    arena = ArenaGrow(
        hooks, map_address=MAP_ADDR, map_slots=[chunk],
        start_node_addr=MAP_ADDR, start_cur=chunk + NODE_BYTES,
        start_first=chunk, start_last=chunk + NODE_BYTES,
        finish_node_addr=MAP_ADDR + span,
        finish_cur=chunk + 31 * 16, finish_first=chunk,
        finish_last=chunk + NODE_BYTES)
    try:
        arena.grow(0x800)
    except LengthError as exc:
        assert str(exc) == LENGTH_ERROR_MESSAGE
    else:
        raise AssertionError("expected LengthError")
    # the cleanup pad unmaps the produced region
    assert ("munmap", REGION, 0x800) in calls


def _overflow_arena(hooks, map_size_field):
    chunk = 0x100000
    span_nodes = map_size_field - 1
    return ArenaGrow(
        hooks, map_address=MAP_ADDR, map_slots=[chunk],
        map_size_field=map_size_field,
        start_node_addr=MAP_ADDR, start_cur=chunk,
        start_first=chunk, start_last=chunk + NODE_BYTES,
        finish_node_addr=MAP_ADDR + span_nodes * 8,
        finish_cur=chunk + 31 * 16, finish_first=chunk,
        finish_last=chunk + NODE_BYTES)


def test_map_growth_size_check_bad_alloc():
    hooks, calls = make_hooks()
    arena = _overflow_arena(hooks, (1 << 59) - 1)  # new size 2^60
    try:
        arena.grow(0x800)
    except BadAlloc:
        pass
    else:
        raise AssertionError("expected BadAlloc")
    assert ("munmap", REGION, 0x800) in calls
    assert not [c for c in calls if c[0] == "new"]


def test_map_growth_size_check_bad_array_new_length():
    hooks, calls = make_hooks()
    arena = _overflow_arena(hooks, (1 << 60) - 1)  # new size 2^61
    try:
        arena.grow(0x800)
    except BadArrayNewLength:
        pass
    else:
        raise AssertionError("expected BadArrayNewLength")
    assert ("munmap", REGION, 0x800) in calls


def test_chunk_alloc_failure_unmaps_region_state_unchanged():
    hooks, calls = make_hooks(fail_new_on=1)
    arena = make_arena(hooks, [31], map_size=4, used=55)
    before = arena.elements()
    try:
        arena.grow(0x800)
    except BadAlloc:
        pass
    else:
        raise AssertionError("expected BadAlloc")
    assert ("munmap", REGION, 0x800) in calls
    assert arena.elements() == before
    assert arena.used == 55


def test_map_alloc_failure_unmaps_region_state_unchanged():
    hooks, calls = make_hooks(fail_new_on=1)
    arena = make_arena(hooks, [31], map_size=1, used=55)
    try:
        arena.grow(0x800)
    except BadAlloc:
        pass
    else:
        raise AssertionError("expected BadAlloc")
    assert ("munmap", REGION, 0x800) in calls
    assert arena.map_size == 1
    assert arena.used == 55


def test_notify_absent_and_dormant_do_nothing():
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3])
    arena.grow(0x800)
    assert not [c for c in calls if c[0] == "wake"]
    tracker = NotifyTracker(head=0x90000, counter=10,
                            head_first=0, head_late=0)
    arena2 = make_arena(hooks, [3], notify=tracker)
    arena2.grow(0x800)
    assert tracker.counter == 10
    assert not [c for c in calls if c[0] == "wake"]


def test_notify_active_adds_counter_and_wakes():
    hooks, calls = make_hooks()
    tracker = NotifyTracker(head=0x90000, counter=10,
                            head_first=1, head_late=0)
    arena = make_arena(hooks, [3], notify=tracker)
    arena.grow(0x800)
    assert tracker.counter == 10 + 0x800
    assert ("wake", 0x90000) in calls
    tracker2 = NotifyTracker(head=0x91000, counter=0,
                             head_first=0, head_late=7)
    arena2 = make_arena(hooks, [3], notify=tracker2)
    arena2.grow(0x40)
    assert tracker2.counter == 0x40
    assert ("wake", 0x91000) in calls


def test_wake_raise_propagates_after_state_lands():
    hooks, calls = make_hooks(wake_raises=True)
    tracker = NotifyTracker(head=0x90000, counter=0, head_first=1)
    arena = make_arena(hooks, [3], used=0, notify=tracker)
    try:
        arena.grow(0x800)
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected RuntimeError")
    assert arena.used == 0x800
    assert tracker.counter == 0x800
    assert arena.elements()[-1] == (REGION, 0x800)
    assert not [c for c in calls if c[0] == "munmap"]


def test_two_grows_cross_the_node_boundary():
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [30], map_size=4)
    assert arena.grow(0x100) == REGION      # fast: 31 elements
    assert arena.grow(0x200) == REGION      # aux: chunk install
    elems = arena.elements()
    assert len(elems) == 32
    assert elems[-2] == (REGION, 0x100)
    assert elems[-1] == (REGION, 0x200)
    assert arena.used == 0x300


def test_start_skip_elements_order_preserved():
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [32, 5], map_size=6, start_index=1,
                       start_skip=20)
    elems = arena.elements()
    assert len(elems) == 12 + 5
    assert arena.grow(0x800) == REGION
    assert len(arena.elements()) == 18


def test_packet_records():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-arena-grow-605d000-115", "records.json")
    records = json.load(open(packet))
    windows = {w["name"]: w for w in records["windows"]}
    assert windows["main"]["start"] == "0x605d000"
    assert windows["main"]["end"] == "0x605d3a1"
    assert windows["main"]["size"] == 929
    assert records["artifact"]["sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["semantics"]["deque_max_size"] == hex(DEQUE_MAX_SIZE)
    assert "0x605d73b" in records["census"]["main"]["direct_calls"]
    assert "0x605d8af" in records["census"]["main"]["direct_calls"]


def test_malformed_size_refused_before_mmap_or_mutation():
    for size in (True, 1.5, -0x800, 1 << 64, "2048"):
        hooks, calls = make_hooks()
        arena = make_arena(hooks, [3], used=100)
        before = (arena.finish_cur, arena.used, arena.elements(),
                  {k: dict(v) for k, v in arena.chunks.items()})
        try:
            arena.grow(size)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed size accepted: %r" % (size,))
        assert calls == []
        assert (arena.finish_cur, arena.used, arena.elements(),
                arena.chunks) == before


def test_iterator_geometry_must_spell_a_node_slot():
    # The start/finish iterators each name one 0x200-byte node:
    # last is first + NODE_BYTES and cur sits on a descriptor
    # slot.  A respelled cur/last/node field installed the
    # descriptor where elements() never walks (or past the
    # chunk end) while grow still returned the region and
    # advanced the used counter.  Refuse before any write
    # lands; the cleanup pad unmaps the produced region.
    def respell(arena, name):
        if name == "finish_cur_between_slots":
            arena.finish_cur = arena.finish_first + 8
        elif name == "finish_cur_past_last":
            arena.finish_cur = arena.finish_last + 16
        elif name == "finish_cur_before_first":
            arena.finish_cur = arena.finish_first - 16
        elif name == "finish_cur_at_last":
            arena.finish_cur = arena.finish_last
        elif name == "start_cur_between_slots":
            arena.start_cur = arena.start_first + 8
        elif name == "finish_last_wider_node":
            arena.finish_last = arena.finish_first + 0x1000
            arena.finish_cur = arena.finish_last - 16
        elif name == "start_past_finish_same_node":
            arena.start_cur = arena.start_first + 32
            arena.finish_cur = arena.finish_first + 16
        elif name == "finish_node_unaligned":
            arena.finish_node = MAP_ADDR + 4
        elif name == "finish_node_before_start":
            arena.finish_node = arena.start_node - 8

    cases = [
        ("finish_cur_between_slots", [3], {}),
        ("finish_cur_past_last", [3], {}),
        ("finish_cur_before_first", [3], {}),
        ("finish_cur_at_last", [3], {}),
        ("start_cur_between_slots", [3], {}),
        ("finish_last_wider_node", [31], {"map_size": 4}),
        ("start_past_finish_same_node", [3], {}),
        ("finish_node_unaligned", [31], {"map_size": 4}),
        ("finish_node_before_start", [32, 3], {"map_size": 4}),
    ]
    for name, counts, kw in cases:
        hooks, calls = make_hooks()
        arena = make_arena(hooks, counts, used=100, **kw)
        respell(arena, name)
        before = (arena.start_node, arena.start_cur, arena.start_first,
                  arena.start_last, arena.finish_node, arena.finish_cur,
                  arena.finish_first, arena.finish_last, arena.used,
                  list(arena.map_slots),
                  {k: dict(v) for k, v in arena.chunks.items()})
        try:
            arena.grow(0x800)
        except ValueError:
            pass
        else:
            raise AssertionError("unspellable geometry accepted: %s"
                                 % name)
        after = (arena.start_node, arena.start_cur, arena.start_first,
                 arena.start_last, arena.finish_node, arena.finish_cur,
                 arena.finish_first, arena.finish_last, arena.used,
                 list(arena.map_slots),
                 {k: dict(v) for k, v in arena.chunks.items()})
        assert after == before, name
        assert ("munmap", REGION, 0x800) in calls, name
        assert not [c for c in calls if c[0] == "new"], name
        try:
            arena.elements()
        except ValueError:
            pass
        else:
            raise AssertionError("elements walked geometry: %s" % name)
    # Boundary controls: a fully consumed start node (start_cur
    # at last) and the auxiliary trigger (finish_cur at
    # last - 16) still spell node slots and grow normally.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [32, 3], map_size=4, start_skip=32)
    assert arena.grow(0x800) == REGION
    assert len(arena.elements()) == 4
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [31], map_size=4)
    assert arena.grow(0x800) == REGION
    assert len(arena.elements()) == 32


def test_iterator_chunk_must_match_its_map_slot():
    # Geometry ties cur/last to first, but first itself must be
    # the chunk the iterator's map slot spells, and the node
    # field must spell that slot.  A first respelled to a
    # foreign chunk (cur/last shifted with it) installed the
    # descriptor where elements() never walks while grow still
    # returned the region and advanced the used counter; a
    # respelled map slot stranded every descriptor of its
    # node; node fields naming no slot were truncated or only
    # refused after the append landed; two slots spelling one
    # chunk walked its descriptors twice.  Refuse before any
    # write lands; the cleanup pad unmaps the produced region.
    def respell(arena, name):
        if name == "finish_first_foreign":
            arena.finish_first += 0x100000
            arena.finish_last += 0x100000
            arena.finish_cur += 0x100000
        elif name == "start_first_foreign":
            arena.start_first += 0x100000
            arena.start_last += 0x100000
            arena.start_cur += 0x100000
        elif name == "finish_slot_foreign":
            arena.map_slots[0] = 0x300000
        elif name == "nodes_between_slots":
            arena.start_node += 4
            arena.finish_node += 4
        elif name == "finish_node_past_map":
            arena.finish_node = MAP_ADDR + 80
        elif name == "start_node_before_map":
            arena.start_node = MAP_ADDR - 8
        elif name == "slots_share_one_chunk":
            arena.map_slots[1] = arena.map_slots[0]
            arena.finish_first = arena.start_first
            arena.finish_last = arena.start_last
            arena.finish_cur = arena.finish_first + 48
        elif name == "slot_spells_no_chunk":
            arena.map_slots[0] = 0
            arena.start_first = 0
            arena.start_last = NODE_BYTES
            arena.start_cur = 0
            arena.finish_first = 0
            arena.finish_last = NODE_BYTES
            arena.finish_cur = 48
            arena.chunks = {0: {0: (0xA0, 0x10), 16: (0xA1, 0x10),
                                32: (0xA2, 0x10)}}

    cases = [
        ("finish_first_foreign", [3], {}),
        ("finish_first_foreign", [31], {"map_size": 4}),
        ("start_first_foreign", [3], {}),
        ("finish_slot_foreign", [3], {}),
        ("nodes_between_slots", [3], {}),
        ("nodes_between_slots", [31], {"map_size": 4}),
        ("finish_node_past_map", [3], {"map_size": 4}),
        ("start_node_before_map", [3], {}),
        ("slots_share_one_chunk", [3, 3], {"map_size": 4}),
        ("slot_spells_no_chunk", [3], {}),
    ]
    for name, counts, kw in cases:
        hooks, calls = make_hooks()
        arena = make_arena(hooks, counts, used=100, **kw)
        respell(arena, name)
        before = (arena.start_node, arena.start_cur, arena.start_first,
                  arena.start_last, arena.finish_node, arena.finish_cur,
                  arena.finish_first, arena.finish_last, arena.used,
                  list(arena.map_slots),
                  {k: dict(v) for k, v in arena.chunks.items()})
        try:
            arena.grow(0x800)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "foreign chunk accepted: %s" % name)
        after = (arena.start_node, arena.start_cur, arena.start_first,
                 arena.start_last, arena.finish_node, arena.finish_cur,
                 arena.finish_first, arena.finish_last, arena.used,
                 list(arena.map_slots),
                 {k: dict(v) for k, v in arena.chunks.items()})
        assert after == before, name
        assert ("munmap", REGION, 0x800) in calls, name
        assert not [c for c in calls if c[0] == "new"], name
        try:
            arena.elements()
        except ValueError:
            pass
        else:
            raise AssertionError(
                "elements walked foreign chunk: %s" % name)
    # Boundary controls: wide spellings read at native width
    # and still grow, and the fabricated max_size / map-growth
    # arithmetic throws keep their native precedence over an
    # unmaterialized node index.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    wide = 1 << 64
    arena.start_first += wide
    arena.start_last += wide
    arena.start_cur += wide
    arena.finish_first += wide
    arena.finish_last += wide
    arena.finish_cur += wide
    arena.start_node += wide
    arena.finish_node += wide
    assert arena.grow(0x800) == REGION
    assert arena.elements()[-1] == (REGION, 0x800)
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()
    test_aux_zero_map_size_allocates_three_slots()


def test_duck_qwords_and_missing_slots_refuse_before_mutation():
    # Hook results and tracker/field qwords are read at native
    # width: a bool/float spelling must not alias a region
    # address or the dormancy qwords, and a slot deleted after
    # construction refuses before the append lands.
    hooks, calls = make_hooks()
    hooks.mmap = lambda size, prot, flags: True
    arena = make_arena(hooks, [3], used=100)
    before = (arena.finish_cur, arena.used, arena.elements())
    try:
        arena.grow(0x2000)
    except ValueError:
        pass
    else:
        raise AssertionError("bool mmap result accepted")
    assert (arena.finish_cur, arena.used, arena.elements()) == before
    hooks, calls = make_hooks()
    tracker = NotifyTracker(head=0x90000, counter=10, head_first=1)
    del tracker.head_first
    arena = make_arena(hooks, [3], used=100, notify=tracker)
    before = (arena.finish_cur, arena.used, arena.elements())
    try:
        arena.grow(0x2000)
    except ValueError:
        pass
    else:
        raise AssertionError("missing tracker slot not refused")
    assert (arena.finish_cur, arena.used, arena.elements()) == before
    # The produced region is unmapped by the cleanup pad.
    assert ("munmap", REGION, 0x2000) in calls
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3])
    del arena.finish_cur
    try:
        arena.grow(0x2000)
    except ValueError:
        pass
    else:
        raise AssertionError("missing finish_cur slot not refused")


def test_exact_stored_slots_required():
    # getattr spelled a deleted slot through a class attribute
    # and found a str-subclass instance-dict key through hash
    # equality, so grow appended against a field nobody stored.
    class SubStr(str):
        pass

    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    state = arena.__dict__
    state[SubStr("finish_cur")] = state.pop("finish_cur")
    try:
        arena.grow(0x2000)
    except ValueError:
        pass
    else:
        raise AssertionError("respelled finish_cur slot accepted")
    assert arena.used == 100

    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    stored = arena.finish_cur
    del arena.finish_cur
    ArenaGrow.finish_cur = stored
    try:
        try:
            arena.grow(0x2000)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "class-attribute finish_cur slot accepted")
    finally:
        del ArenaGrow.finish_cur
    assert arena.used == 100

    # Exact stored slots still grow as before.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    assert arena.grow(0x2000) == REGION
    assert arena.used == 100 + 0x2000

def test_live_descriptor_slots_must_hold_descriptors():
    # Every live descriptor slot of a real deque holds a
    # constructed descriptor: middle nodes are full, the start
    # node is full from start.cur on, the finish node is full
    # up to finish.cur.  A live slot with no descriptor made
    # grow return the region while elements() silently walked
    # past the missing descriptors.
    def refuse(mutate, counts=(32, 32, 3), map_size=8,
               start_index=1, start_skip=0):
        hooks, calls = make_hooks()
        arena = make_arena(hooks, list(counts), map_size=map_size,
                           start_index=start_index,
                           start_skip=start_skip, used=100)
        mutate(arena)
        before = (arena.finish_cur, arena.used,
                  {k: dict(v) for k, v in arena.chunks.items()},
                  list(arena.map_slots))
        try:
            arena.elements()
        except ValueError:
            pass
        else:
            raise AssertionError("missing live descriptor walked")
        try:
            arena.grow(0x800)
        except ValueError:
            pass
        else:
            raise AssertionError("missing live descriptor grew")
        assert (arena.finish_cur, arena.used,
                {k: dict(v) for k, v in arena.chunks.items()},
                list(arena.map_slots)) == before
        # The cleanup pad unmaps the produced region; the
        # refusal lands before any operator_new call.
        assert ("munmap", REGION, 0x800) in calls
        assert not [c for c in calls if c[0] == "new"]

    mid = lambda a: a.map_slots[2]
    # Middle slot respelled to a chunk with no contents entry.
    refuse(lambda a: a.map_slots.__setitem__(2, 0x900000))
    # Middle chunk contents dropped entirely.
    refuse(lambda a: a.chunks.pop(mid(a)))
    # One live offset dropped from a middle chunk.
    refuse(lambda a: a.chunks[mid(a)].pop(160))
    # One live offset dropped from the finish chunk.
    refuse(lambda a: a.chunks[a.finish_first].pop(16))
    # One live offset dropped from the start chunk.
    refuse(lambda a: a.chunks[a.start_first].pop(320), start_skip=5)
    # Start chunk contents dropped entirely.
    refuse(lambda a: a.chunks.pop(a.start_first))
    # The auxiliary path refuses before installing a chunk.
    refuse(lambda a: a.chunks[a.map_slots[14]].pop(0),
           counts=(32, 32, 31), map_size=16, start_index=13)

    # Controls: complete states grow as before, including a
    # middle slot respelled together with its full contents
    # (the chunk simply lives elsewhere) and the auxiliary
    # recenter path; the fabricated field-only throws keep
    # their native precedence.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [32, 32, 3], map_size=8,
                       start_index=1, used=100)
    arena.chunks[0x900000] = arena.chunks.pop(arena.map_slots[2])
    arena.map_slots[2] = 0x900000
    assert arena.grow(0x800) == REGION
    assert len(arena.elements()) == 68
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [32, 32, 31], map_size=16,
                       start_index=13, used=100)
    assert arena.grow(0x800) == REGION
    assert len(arena.elements()) == 96
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()
    test_aux_zero_map_size_allocates_three_slots()

def test_chunk_contents_must_spell_descriptor_slots():
    # A chunk holds 16-byte descriptor slots: contents spelled
    # any other way are no descriptor the node holds. A bool or
    # float key hash-aliases a slot, a between-slot or past-node
    # key names a descriptor elements() never walks, two keys
    # masking to one slot name two descriptors for one slot,
    # and a value that is no (address, length) qword pair was
    # returned as an element verbatim while grow still landed.
    chunk = 0x100000
    good = {0: (0xA0, 0x10), 16: (0xA1, 0x10), 32: (0xA2, 0x10)}
    refusals = [
        {False: (0xA0, 0x10), 16: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: (0xA0, 0x10), 16.0: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: (0xA0, 0x10), 8: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: (0xA0, 0x10), 16: (0xA1, 0x10), 512: (0xA2, 0x10)},
        {0: (0xA0, 0x10), 16: (0xA1, 0x10),
         (1 << 64) + 16: (0xB1, 0x10), 32: (0xA2, 0x10)},
        {0: "junk", 16: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: (True, 0x10), 16: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: (0xA0,), 16: (0xA1, 0x10), 32: (0xA2, 0x10)},
        {0: [0xA0, 0x10], 16: (0xA1, 0x10), 32: (0xA2, 0x10)},
        [0],
    ]
    for inner in refusals:
        hooks, calls = make_hooks()
        arena = make_arena(hooks, [3], used=100)
        arena.chunks[chunk] = inner
        before = (arena.finish_cur, arena.used, arena.chunks)
        try:
            arena.elements()
        except ValueError:
            pass
        else:
            raise AssertionError(
                "unspellable contents walked: %r" % (inner,))
        try:
            arena.grow(0x800)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "unspellable contents grew: %r" % (inner,))
        assert (arena.finish_cur, arena.used, arena.chunks) == before
        # The cleanup pad unmaps the produced region.
        assert ("munmap", REGION, 0x800) in calls
    # Wide spellings of a slot and a qword read at native width:
    # the descriptor is found, and grow respells it in place.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    arena.chunks[chunk] = {0: ((1 << 64) + 9, 0x10),
                           (1 << 64) + 16: (0xA1, 0x10),
                           32: (0xA2, 0x10)}
    assert arena.elements() == [(9, 0x10), (0xA1, 0x10), (0xA2, 0x10)]
    assert arena.grow(0x800) == REGION
    assert arena.chunks[chunk][0] == (9, 0x10)
    assert arena.chunks[chunk][16] == (0xA1, 0x10)
    assert all(type(k) is int for k in arena.chunks[chunk])
    assert arena.elements()[-1] == (REGION, 0x800)
    # Spellable contents outside the walked range still grow:
    # consumed start-node slots and a stale slot past finish.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100, start_skip=1)
    arena.chunks[chunk][48] = (0xDEAD, 0x10)
    assert arena.elements() == [(0xABC001, 0x1000), (0xABC002, 0x1000)]
    assert arena.grow(0x800) == REGION
    assert arena.elements()[-1] == (REGION, 0x800)
    assert arena.chunks[chunk] == {
        16: (0xABC001, 0x1000), 32: (0xABC002, 0x1000),
        48: (REGION, 0x800)}


def test_operator_new_result_must_spell_fresh_storage():
    # The throwing operator new either raises BadAlloc or
    # returns storage aliasing nothing live.  A null or
    # duplicate chunk result was installed after finish and
    # grow returned the region with used advanced, leaving a
    # deque elements() itself refuses; a result aliasing the
    # map array or a live chunk overlaid descriptor storage on
    # live state; a null/old-map/live-chunk map result rehomed
    # the deque onto storage it already owned and then freed
    # the map still in use.
    def hooks_returning(values):
        calls = []
        seq = list(values)

        def mmap(size, prot, flags):
            calls.append(("mmap", size, prot, flags))
            return REGION

        def operator_new(nbytes):
            calls.append(("new", nbytes))
            return seq.pop(0) if seq else 0x60000000

        hooks = Hooks(
            mmap=mmap,
            munmap=lambda a, l: calls.append(("munmap", a, l)),
            operator_new=operator_new,
            operator_delete=lambda a, l: calls.append(
                ("delete", a, l)),
            wake=lambda head: calls.append(("wake", head)))
        return hooks, calls

    def refuse(counts, map_size, start_index, values,
               map_landed=False):
        hooks, calls = hooks_returning(values)
        arena = make_arena(hooks, counts, map_size=map_size,
                           start_index=start_index, used=100)
        before_elements = arena.elements()
        before = (arena.map_address, arena.map_size,
                  list(arena.map_slots), arena.finish_node,
                  arena.finish_cur, arena.finish_first, arena.used,
                  {k: dict(v) for k, v in arena.chunks.items()})
        try:
            arena.grow(0x800)
        except ValueError:
            pass
        else:
            raise AssertionError("aliasing allocation grew")
        # The cleanup pad unmaps the produced region; used and
        # the walked descriptors never move.  When the map
        # reallocation already landed (chunk refused after it),
        # that is exactly where a BadAlloc from the chunk
        # allocation leaves the object too.
        assert ("munmap", REGION, 0x800) in calls
        assert arena.used == 100
        assert arena.elements() == before_elements
        if not map_landed:
            assert (arena.map_address, arena.map_size,
                    list(arena.map_slots), arena.finish_node,
                    arena.finish_cur, arena.finish_first,
                    arena.used,
                    {k: dict(v) for k, v in
                     arena.chunks.items()}) == before
            assert not [c for c in calls if c[0] == "delete"]

    # Chunk allocation (map slack / recenter shapes).
    refuse([31], 4, 0, [0])                    # null chunk
    refuse([32, 31], 8, 1, [0x100000])         # start chunk again
    refuse([32, 31], 8, 1, [0x110000])         # finish chunk again
    refuse([31], 4, 0, [MAP_ADDR])             # the map array
    refuse([31], 4, 0, [0x100000 + 16])        # inside a live chunk
    refuse([31], 4, 0, [MAP_ADDR - 16])        # overlapping the map
    # Map allocation: refused before the old map is deleted.
    refuse([31], 1, 0, [0])                    # null map
    refuse([31], 1, 0, [MAP_ADDR])             # the old map itself
    refuse([31], 1, 0, [0x100000])             # a live chunk
    # Chunk refused after a genuine map reallocation landed.
    refuse([31], 1, 0, [0x70000000, 0x70000000], map_landed=True)
    refuse([31], 1, 0, [0x70000000, 0], map_landed=True)

    # Controls: fresh results grow exactly as before on the
    # slack, new-map, recenter, and zero-map-size paths, and
    # the fabricated field-only throws keep their precedence.
    for counts, map_size, start_index in (
            ([31], 4, 0), ([31], 1, 0), ([32, 32, 31], 16, 13)):
        hooks, calls = make_hooks()
        arena = make_arena(hooks, counts, map_size=map_size,
                           start_index=start_index, used=100)
        assert arena.grow(0x800) == REGION
        assert arena.used == 100 + 0x800
    # A chunk reusing the just-freed old map address is
    # genuinely fresh storage, not an alias.
    hooks, calls = hooks_returning([0x70000000, MAP_ADDR])
    arena = make_arena(hooks, [31], map_size=1, used=100)
    assert arena.grow(0x800) == REGION
    assert arena.finish_first == MAP_ADDR
    assert len(arena.elements()) == 32
    test_aux_zero_map_size_allocates_three_slots()
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()
    test_chunk_alloc_failure_unmaps_region_state_unchanged()
    test_map_alloc_failure_unmaps_region_state_unchanged()


def test_mmap_result_must_spell_fresh_storage():
    # The anonymous mmap producer returns a fresh mapping or
    # MAP_FAILED, never storage the deque already owns.  A
    # result spelling the map array or a live chunk was
    # appended and returned as fresh arena storage (used
    # advanced), so the caller writes over the deque itself
    # and a later destroy munmaps the deque's own storage; a
    # result wrapping past 2**64 spells no region at all.
    # Refusal must not munmap the aliased storage either.
    def hooks_returning(address):
        calls = []
        hooks = Hooks(
            mmap=lambda size, prot, flags: address,
            munmap=lambda a, l: calls.append(("munmap", a, l)),
            operator_new=lambda n: calls.append(("new", n))
            or 0x50000000,
            operator_delete=lambda a, l: calls.append(
                ("delete", a, l)),
            wake=lambda head: calls.append(("wake", head)))
        return hooks, calls

    def refuse(counts, map_size, address, size=0x1000):
        hooks, calls = hooks_returning(address)
        arena = make_arena(hooks, counts, map_size=map_size,
                           used=100)
        before = (arena.map_address, list(arena.map_slots),
                  arena.finish_cur, arena.used, arena.elements(),
                  {k: dict(v) for k, v in arena.chunks.items()})
        try:
            arena.grow(size)
        except ValueError:
            pass
        else:
            raise AssertionError("aliasing region grew")
        assert (arena.map_address, list(arena.map_slots),
                arena.finish_cur, arena.used, arena.elements(),
                {k: dict(v) for k, v in
                 arena.chunks.items()}) == before
        # No munmap of the live storage, no chunk allocation.
        assert calls == []

    refuse([3], 4, MAP_ADDR)                 # the map array
    refuse([3], 4, MAP_ADDR + 8)             # inside the map
    refuse([3], 4, MAP_ADDR - 0x800)         # overlapping the map
    refuse([3], 4, 0x100000)                 # a live chunk
    refuse([3], 4, 0x100000 + 0x100)         # inside a live chunk
    refuse([3], 4, 0x100000 - 0x800)         # overlapping a chunk
    refuse([3], 4, 0x100000 + NODE_BYTES - 16)  # chunk tail
    refuse([3], 4, (1 << 64) - 0x800)        # wraps past 2**64
    refuse([31], 4, 0x100000)                # aux path, chunk alias

    # Controls: fresh and merely adjacent regions grow exactly
    # as before, and the fabricated field-only throws keep
    # their precedence over the region gate.
    for address in (REGION, 0x100000 + NODE_BYTES, MAP_ADDR + 32,
                    0x100000 - 0x1000):
        hooks, calls = hooks_returning(address)
        arena = make_arena(hooks, [3], map_size=4, used=100)
        assert arena.grow(0x1000) == address
        assert arena.used == 100 + 0x1000
        assert arena.elements()[-1] == (address, 0x1000)
    test_length_error_at_deque_max_size()
    test_mmap_failure_returns_zero_untouched()
    test_two_grows_cross_the_node_boundary()



def test_live_storage_must_not_wrap_past_address_space():
    # No allocation spells storage wrapping past 2**64.  A node
    # chunk wrapping past the top made elements() silently drop
    # its live descriptors, and grow still landed (used advanced,
    # descriptor installed at a negative offset) leaving a deque
    # elements() itself then refused; a wrapping map array or
    # chunk tail let an mmap result alias the wrapped tail as
    # fresh arena storage.  Storage ending exactly at the top
    # still spells a whole map/chunk and grows as before.
    top = 1 << 64

    def wrapping_arena(hooks, map_addr=MAP_ADDR, slots=None,
                       finish_index=0, start_chunk=0x100000,
                       finish_chunk=0x100000, finish_count=3):
        if slots is None:
            slots = [finish_chunk, 0, 0, 0]
        arena = ArenaGrow(
            hooks, map_address=map_addr, map_slots=slots,
            start_node_index=0, finish_node_index=finish_index,
            start_cur=start_chunk % top, start_first=start_chunk % top,
            start_last=(start_chunk + NODE_BYTES) % top,
            finish_cur=(finish_chunk + finish_count * 16) % top,
            finish_first=finish_chunk % top,
            finish_last=(finish_chunk + NODE_BYTES) % top, used=100)
        return arena

    def fill(arena, chunk, count):
        arena.chunks[chunk % top] = {
            k * 16: (0xABC000 + k, 0x1000) for k in range(count)}

    def refuse(build, produced=REGION):
        hooks, calls = make_hooks()
        if produced != REGION:
            hooks.mmap = lambda size, prot, flags: produced
        arena = build(hooks)
        before = (arena.map_address, list(arena.map_slots),
                  arena.finish_cur, arena.used,
                  {k: dict(v) for k, v in arena.chunks.items()})
        for action in (arena.elements, lambda: arena.grow(0x800)):
            try:
                action()
            except ValueError:
                pass
            else:
                raise AssertionError("wrapping storage walked/grew")
        assert (arena.map_address, list(arena.map_slots),
                arena.finish_cur, arena.used,
                {k: dict(v) for k, v in arena.chunks.items()}) == before
        # The cleanup pad unmaps the produced region; no chunk
        # allocation is reached on either path.
        assert [c for c in calls if c[0] != "mmap"] == \
            [("munmap", produced, 0x800)]

    chunk = top - 0x100
    # Finish chunk wraps, finish.cur past the wrap (fast path).
    def build_fast(hooks):
        arena = wrapping_arena(hooks, slots=[chunk, 0, 0, 0],
                               start_chunk=chunk, finish_chunk=chunk,
                               finish_count=20)
        fill(arena, chunk, 20)
        return arena
    refuse(build_fast)
    # Finish chunk wraps on the auxiliary path (31 live).
    def build_aux(hooks):
        arena = wrapping_arena(hooks, slots=[chunk, 0, 0, 0],
                               start_chunk=chunk, finish_chunk=chunk,
                               finish_count=31)
        fill(arena, chunk, 31)
        return arena
    refuse(build_aux)
    # Middle chunk wraps; the mmap result spells its wrapped tail.
    def build_middle(hooks):
        arena = wrapping_arena(
            hooks, slots=[0x100000, chunk, 0x120000, 0],
            finish_index=2, finish_chunk=0x120000)
        fill(arena, 0x100000, 32)
        fill(arena, chunk, 32)
        fill(arena, 0x120000, 3)
        return arena
    refuse(build_middle, produced=0x40)
    # Map array wraps; the mmap result spells its wrapped tail.
    def build_map(hooks):
        arena = wrapping_arena(hooks, map_addr=top - 16)
        fill(arena, 0x100000, 3)
        return arena
    refuse(build_map, produced=8)

    # Controls: chunk/map ending exactly at the top, and the
    # fabricated field-only throws keep their precedence.
    for map_addr, ctrl_chunk in ((MAP_ADDR, top - NODE_BYTES),
                                 (top - 32, 0x100000),
                                 (MAP_ADDR, 0x100000)):
        hooks, calls = make_hooks()
        arena = wrapping_arena(hooks, map_addr=map_addr,
                               slots=[ctrl_chunk, 0, 0, 0],
                               start_chunk=ctrl_chunk,
                               finish_chunk=ctrl_chunk)
        fill(arena, ctrl_chunk, 3)
        assert len(arena.elements()) == 3
        assert arena.grow(0x800) == REGION
        assert arena.used == 100 + 0x800
        assert arena.elements()[-1] == (REGION, 0x800)
        assert [c for c in calls if c[0] != "mmap"] == []
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()
    test_aux_zero_map_size_allocates_three_slots()



def test_live_descriptor_must_spell_a_produced_region():
    # The producer only installs a nonzero address with a
    # nonzero length fitting below 2**64 and aliasing no deque
    # storage.  A live descriptor spelling a null, empty,
    # wrapping, or deque-aliasing region was returned by
    # elements() as arena storage and grow appended past it.
    bad = [(2**64 - 0x100, 0x1000), (0, 0x1000), (0x900000, 0),
           (MAP_ADDR + 8, 0x1000), (0x100100, 0x200), "junk"]
    for descriptor in bad:
        for counts in ([3], [31]):  # fast and auxiliary paths
            hooks, calls = make_hooks()
            arena = make_arena(hooks, counts, map_size=4, used=100)
            arena.chunks[0x100000][0] = descriptor
            for action in (arena.elements,
                           lambda: arena.grow(0x100)):
                try:
                    action()
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        "unproduced region walked/grew: %r"
                        % (descriptor,))
            assert arena.used == 100
            assert [c for c in calls if c[0] != "mmap"] == \
                [("munmap", REGION, 0x100)]
    # Controls: ordinary, ending exactly at the top, adjacent
    # to the map, and a duplicate of the produced region (two
    # grows may return one address) all grow as before; stale
    # descriptors outside the live range are not read.
    for descriptor in [(0x900000, 0x1000),
                       (2**64 - 0x1000, 0x1000),
                       (MAP_ADDR - 0x1000, 0x1000),
                       (REGION, 0x100)]:
        hooks, calls = make_hooks()
        arena = make_arena(hooks, [3], map_size=4, used=100)
        arena.chunks[0x100000][0] = descriptor
        assert len(arena.elements()) == 3
        assert arena.grow(0x100) == REGION
        assert arena.used == 356
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], map_size=4, used=100)
    arena.chunks[0x100000][3 * 16] = (2**64 - 0x100, 0x1000)
    assert len(arena.elements()) == 3
    assert arena.grow(0x100) == REGION
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [32, 3], map_size=6, start_index=1,
                       start_skip=20, used=100)
    arena.chunks[0x100000][0] = (0, 0x1000)
    assert len(arena.elements()) == 15
    assert arena.grow(0x100) == REGION
    # Fabricated field-only throws keep their precedence.
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()

def test_aux_finish_at_last_materialized_slot_leaks_no_chunk():
    # _append_aux trusts the map_size field for slack: a field
    # claiming slots past finish while finish sits in the last
    # materialized slot skipped the map growth, allocated the
    # node chunk, and only then refused the missing slot,
    # leaking the chunk (operator_new with no operator_delete).
    for counts, slots, field in (([31], 1, 2), ([31], 1, 100),
                                 ([32, 32, 32, 31], 4, 5),
                                 ([32, 32, 32, 31], 4, 100)):
        hooks, calls = make_hooks()
        arena = make_arena(hooks, counts, map_size=slots, used=100)
        arena.map_size = field
        before = (list(arena.map_slots), arena.finish_node,
                  arena.finish_cur, len(arena.elements()))
        try:
            arena.grow(0x100)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "unmaterialized slot grew: field %d slots %d"
                % (field, slots))
        assert arena.used == 100
        assert (list(arena.map_slots), arena.finish_node,
                arena.finish_cur, len(arena.elements())) == before
        # Cleanup munmap only: no chunk was allocated to leak.
        assert [c for c in calls if c[0] != "mmap"] == \
            [("munmap", REGION, 0x100)]
    # Controls: a field past the materialized map still grows
    # while a materialized slot follows finish, the fast path
    # never needs that slot, and an honest field at the last
    # slot grows the map as before.
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [31], map_size=4, used=100)
    arena.map_size = 100
    assert arena.grow(0x100) == REGION
    assert arena.used == 356
    assert len(arena.elements()) == 32
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], map_size=1, used=100)
    arena.map_size = 100
    assert arena.grow(0x100) == REGION
    assert not [c for c in calls if c[0] == "new"]
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [31], map_size=1, used=100)
    assert arena.grow(0x100) == REGION
    assert arena.map_size == 4
    assert len(arena.elements()) == 32
    # Fabricated field-only throws keep their precedence.
    test_length_error_at_deque_max_size()
    test_map_growth_size_check_bad_alloc()
    test_map_growth_size_check_bad_array_new_length()


def test_pinned_constants_refused_0015():
    # U64=255 refused a 0x2000 size as past the qword width;
    # DESCRIPTOR_BYTES=8 / NODE_BYTES=256 spelled the node
    # geometry another shape; MMAP_PROT/FLAGS=0 called mmap
    # with no protection/flags; MAP_FAILED=0 left the -1
    # failure result unrecognised; DEQUE_MAX_SIZE=0 skipped
    # the length guard at the true max and
    # LENGTH_ERROR_MESSAGE='' emptied its message.
    saved = {name: getattr(tool, name) for name in (
        'U64', 'DESCRIPTOR_BYTES', 'NODE_BYTES', 'MMAP_PROT',
        'MMAP_FLAGS', 'MAP_FAILED', 'DEQUE_MAX_SIZE',
        'LENGTH_ERROR_MESSAGE')}

    def max_arena():
        hooks, _calls = make_hooks()
        chunk = 0x100000
        span = (1 << 54) * 8
        return ArenaGrow(
            hooks, map_address=MAP_ADDR, map_slots=[chunk],
            start_node_addr=MAP_ADDR, start_cur=chunk + NODE_BYTES,
            start_first=chunk, start_last=chunk + NODE_BYTES,
            finish_node_addr=MAP_ADDR + span,
            finish_cur=chunk + 31 * 16, finish_first=chunk,
            finish_last=chunk + NODE_BYTES)

    try:
        cases = []
        for field, bad in (('U64', 255), ('DESCRIPTOR_BYTES', 8),
                           ('NODE_BYTES', 256), ('MMAP_PROT', 0),
                           ('MMAP_FLAGS', 0)):
            hooks, _calls = make_hooks()
            arena = make_arena(hooks, [3], used=100)
            cases.append((field, bad,
                          (lambda arena=arena: arena.grow(0x2000))))
        hooks, _calls = make_hooks(fail_mmap=True)
        arena = make_arena(hooks, [3], used=7)
        cases.append(('MAP_FAILED', 0,
                      (lambda arena=arena: arena.grow(0x2000))))
        for field, bad in (('DEQUE_MAX_SIZE', 0),
                           ('LENGTH_ERROR_MESSAGE', '')):
            arena = max_arena()
            cases.append((field, bad,
                          (lambda arena=arena: arena.grow(0x800))))
        for field, bad, call in cases:
            setattr(tool, field, bad)
            try:
                try:
                    call()
                except ValueError as exc:
                    assert "not the pinned value" in str(exc), exc
                else:
                    raise AssertionError(
                        "tampered %s accepted" % field)
            finally:
                setattr(tool, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(tool, name, value)
    hooks, calls = make_hooks()
    arena = make_arena(hooks, [3], used=100)
    assert arena.grow(0x2000) == REGION
    assert ("mmap", 0x2000, MMAP_PROT, MMAP_FLAGS) in calls
    try:
        max_arena().grow(0x800)
    except LengthError as exc:
        assert str(exc) == LENGTH_ERROR_MESSAGE
    else:
        raise AssertionError("expected LengthError")

TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


def main():
    failed = 0
    for test in TESTS:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - report and continue
            failed += 1
            print("FAIL", test.__name__, ":", exc)
        else:
            print("PASS", test.__name__)
    print("%d passed, %d failed" % (len(TESTS) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
