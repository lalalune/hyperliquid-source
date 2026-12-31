#!/usr/bin/env python3
"""RE-009 #3923: execute the two hash-signature recheck bodies 0x5afa3b0 / 0x5afa5d0 of node #115.

Both bodies take `(tracker, ctx, stake, &&vset)`. They call a producer (0x5373e40 /
0x5374b70) that selects the first supported candidate of every pending height and returns
one 0x68-byte row per new selection; then, per row, they raise the watermark, schedule the
height in the +0x60 map (0x4dbe1e0), set the seal marker when the height equals ctx+0x10 and
prune with `height.saturating_sub(50_000)` (0x5376f80 / 0x5376540).

This script runs both bodies in the shared offline interpreter tools/x86_115.py with every
direct callee executed from the target bytes, except the shared stake check 0x36c7f70
(13 callers, RE-008-digest-quorum-votes-115), which Python serves with the published
`2*total < 3*S` formula over the 32-byte key set it is handed. Allocator, memcmp, memcpy and
grow GOT slots are served by Python. The binary is never run. Standard library only.

    python3 -B research/work-items/RE-009-i3923-hash-signature-recheck-115/verify.py [--write]
"""

import argparse
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

BODIES = {
    0x5AFA3B0: {"producer": 0x5373E40, "prune": 0x5376F80},
    0x5AFA5D0: {"producer": 0x5374B70, "prune": 0x5376540},
}
FIRST = 0x5AFA3B0
STAKE = 0x36C7F70
SCHEDULE = 0x4DBE1E0
ONCE_STATE = 0x64F01D8
ONCE_SLOT = 0x64DF9F0
GOT = {
    0x64DF480: "alloc", 0x64DF4A0: "dealloc", 0x64DF498: "fail", 0x64DF490: "fail",
    0x64DF588: "realloc", 0x64DF580: "fail", 0x64DF590: "fail",
    0x64DFB50: "memcmp", 0x64DF508: "memcpy",
    0x64DF568: "memcpy", 0x64E4E08: "sort20",
    0x64DF4C0: "fail", 0x64DF6B8: "fail", 0x64DF830: "fail", 0x64DF520: "fail", 0x64DF770: "fail",
    ONCE_SLOT: "once",
}


def real_slots(image):
    """Every .got slot whose R_X86_64_RELATIVE target is an FDE start: the call through it runs
    the target bytes (RawVec grow_one / finish_grow and similar). Python-served slots override."""
    got = image.named[".got"]
    lo, hi = got["address"], got["address"] + got["size"]
    starts = image.starts
    return {slot: t for slot, t in image.relative().items() if lo <= slot < hi and t in starts}
FAKE = 0x5100_0000
SETUP_BASE = x.HEAP_BASE + 0x1000
CODE_BASE = x.HEAP_BASE + 0x200000
MAP_NONE = 1 << 63
U64 = (1 << 64) - 1
WINDOW = 50_000

H_LEAF, H_INTERNAL = 0x380, 0x3E0
C_LEAF = 0x430
V_LEAF, V_INTERNAL = 0xE8, 0x148


# The instruction right after the producer call in each body: rows = {cap, ptr, len} at rsp+0x60.
AFTER_PRODUCER = {0x5AFA3D9: 0x5AFA3B0, 0x5AFA5F9: 0x5AFA5D0}


class Machine(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.rows = None

    def step(self, row):
        if row.va in AFTER_PRODUCER and self.rows is None:
            sp = self.regs[x.RSP]
            ptr, n = self.memory.read(sp + 0x68, 8), self.memory.read(sp + 0x70, 8)
            self.rows = [read_row(self, ptr + 0x68 * i) for i in range(n)]
        return super().step(row)


def read_keys(m, words, stride, size, ids):
    cap, ptr, head, length = words
    if cap == MAP_NONE:
        return "btree"
    return tuple(ids.get(m.memory.bytes_at(ptr + ((head + i) % cap) * stride, size), -1) for i in range(length))


def read_row(m, at):
    """0x68-byte producer row: +0 height, +8 keys32 map clone, +0x28 keys20 map clone, +0x48 digest."""
    words = lambda o: tuple(m.memory.read(at + o + 8 * i, 8) for i in range(4))  # noqa: E731
    return (m.memory.read(at, 8), DIGEST_ID.get(m.memory.bytes_at(at + 0x48, 32), -1),
            read_keys(m, words(8), 0x68, 32, KEY32_ID), read_keys(m, words(0x28), 0x60, 20, ADDR_ID))


class Heap:
    def __init__(self, m):
        self.m = m
        self.setup_next = SETUP_BASE
        self.code_next = CODE_BASE
        self.live = {}
        self.owner = {}
        self.tag = "fixed"
        self.errors = []
        self.stake_calls = []
        self.once_calls = 0
        self.case = None

    def take(self, size, code):
        if code:
            at = self.code_next = (self.code_next + 15) & ~15
            self.code_next += max(size, 1)
        else:
            at = self.setup_next = (self.setup_next + 15) & ~15
            self.setup_next += max(size, 1)
            self.owner[at] = self.tag
        self.live[at] = size
        return at

    def alloc(self, m):
        m.regs[x.RAX] = self.take(m.regs[x.RDI], True)

    def dealloc(self, m):
        ptr, size = m.regs[x.RDI], m.regs[x.RSI]
        if self.live.get(ptr) != size:
            self.errors.append("dealloc %#x size %#x (live %r)" % (ptr, size, self.live.get(ptr)))
        self.live.pop(ptr, None)

    def realloc(self, m):
        """realloc(ptr, new_size) as called by finish_grow 0x5963650 for align <= 16."""
        ptr, size = m.regs[x.RDI], m.regs[x.RSI]
        old = self.live.get(ptr)
        if old is None:
            self.errors.append("realloc of %#x not live" % ptr)
            old = 0
        at = self.take(size, True)
        m.memory.copy(at, ptr, min(old, size))
        self.live.pop(ptr, None)
        m.regs[x.RAX] = at

    def memcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.regs[x.RAX] = 0
        if not n:
            return
        for p, q in zip(m.memory.bytes_at(a, n), m.memory.bytes_at(b, n)):
            if p != q:
                m.regs[x.RAX] = (p - q) & U64
                break

    def memcpy(self, m):
        if m.regs[x.RDX]:
            m.memory.copy(m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def sort20(self, m):
        base, n = m.regs[x.RDI], m.regs[x.RSI]
        rows = sorted(m.memory.bytes_at(base + 20 * i, 20) for i in range(n))
        m.memory.put_bytes(base, b"".join(rows))

    def once(self, m):
        self.once_calls += 1

    def fail(self, m):
        raise x.Halt("panic or alloc-error slot reached")

    def stake(self, m):
        """0x36c7f70(stake, key, &set32): served from RE-008's formula."""
        keys = read_set32(m, m.regs[x.RDX])
        ids = sorted(KEY32_ID.get(k, -1) for k in keys)
        self.stake_calls.append((m.regs[x.RSI], tuple(ids)))
        weights = self.case["weights"]
        s = sum(weights.get(i, 0) for i in ids)
        m.regs[x.RAX] = int(2 * self.case["total"] < 3 * s)


def addr20(n):
    return bytes([0x10 + n, 0xA0]) + bytes((n * 13 + j * 29) & 0xFF for j in range(18))


def key32(n):
    return bytes([0x40 + n]) + bytes((n * 17 + j * 11 + 3) & 0xFF for j in range(31))


KEY32_ID = {key32(n): n for n in range(64)}
ADDR_ID = {addr20(n): n for n in range(64)}


def digest(n):
    return bytes((0x31 * j + 7 * n + 5) & 0xFF for j in range(32))


DIGEST_ID = {digest(n): n for n in range(256)}   # 7 is odd, so ids 0..255 give distinct digests
UNSET_DIGEST, BOUNDARY_DIGEST = 255, 254


def read_set32(m, at):
    """BTreeSet<[u8; 32]> {root, height, len}; keys +0 stride 0x20, parent +0x160, len u16 +0x16a, edges +0x170."""
    root, height, length = (m.memory.read(at + 8 * i, 8) for i in range(3))
    keys = []

    def walk(node, level):
        n = m.memory.read(node + 0x16A, 2)
        for i in range(n + 1):
            if level:
                walk(m.memory.read(node + 0x170 + 8 * i, 8), level - 1)
            if i < n:
                keys.append(m.memory.bytes_at(node + 0x20 * i, 32))
    if root:
        walk(root, height)
    if len(keys) != length:
        raise x.Halt("set32 length %d != %d keys" % (length, len(keys)))
    return keys


# ------------------------------------------------------------------ fixtures

def write_words(m, at, words):
    for i, w in enumerate(words):
        m.memory.write(at + 8 * i, 8, w)


def write_flat(heap, rows, stride, writer, wrap=0, spare=0):
    cap = len(rows) + spare
    if cap == 0:
        return (0, 8, 0, 0)
    buf = heap.take(cap * stride, False)
    head = wrap % cap if wrap else 0
    for i, row in enumerate(rows):
        writer(buf + ((head + i) % cap) * stride, row)
    return (cap, buf, head, len(rows))


def write_candidate(heap, at, cand):
    """0x40-byte candidate: +0 keys32 map of 0x68-byte rows, +0x20 keys20 map of 0x60-byte rows."""
    m = heap.m

    def long(row_at, n):
        m.memory.put_bytes(row_at, key32(n))
        m.memory.put_bytes(row_at + 0x20, bytes((0x33 + n + j) & 0xFF for j in range(0x48)))

    def short(row_at, n):
        m.memory.put_bytes(row_at, addr20(n))
        m.memory.put_bytes(row_at + 0x14, bytes((0x5A + n + j) & 0xFF for j in range(0x4C)))
    # Flat L1Map rows are key-ordered: key32(n) and addr20(n) both sort by n.
    write_words(m, at, write_flat(heap, sorted(cand["long"]), 0x68, long, cand.get("wrap", 0), cand.get("spare", 0)))
    write_words(m, at + 0x20, write_flat(heap, sorted(cand["short"]), 0x60, short, cand.get("wrap", 0), cand.get("spare", 0)))


def write_candidates(heap, at, cands, form):
    m = heap.m
    cands = sorted(cands, key=lambda c: digest(c["digest"]))
    if form == "btree" and cands:
        node = heap.take(C_LEAF, False)
        m.memory.write(node + 0x420, 8, 0)
        m.memory.write(node + 0x42A, 2, len(cands))
        for i, c in enumerate(cands):
            m.memory.put_bytes(node + 0x2C0 + 0x20 * i, digest(c["digest"]))
            write_candidate(heap, node + 0x40 * i, c)
        write_words(m, at, (MAP_NONE, node, 0, len(cands)))
        return

    def row(row_at, c):
        m.memory.put_bytes(row_at, digest(c["digest"]))
        write_candidate(heap, row_at + 0x20, c)
    write_words(m, at, write_flat(heap, cands, 0x60, row, len(cands) // 2, len(cands) % 2))


def write_value(heap, at, entry):
    m = heap.m
    saved, heap.tag = heap.tag, ("row", entry["h"])
    write_candidates(heap, at, entry["cands"], entry["cform"])
    heap.tag = saved
    m.memory.write(at + 0x20, 1, 0 if entry["sel"] is not None else 1)
    m.memory.put_bytes(at + 0x21, digest(entry["sel"] if entry["sel"] is not None else UNSET_DIGEST))
    m.memory.put_bytes(at + 0x41, bytes([0x77] * 7))


def write_height_btree(heap, entries):
    m = heap.m
    if not entries:
        return (MAP_NONE, 0, 0, 0)

    def leaf(chunk):
        node = heap.take(H_LEAF, False)
        m.memory.write(node + 0x37A, 2, len(chunk))
        for i, e in enumerate(chunk):
            m.memory.write(node + 8 + 8 * i, 8, e["h"])
            write_value(heap, node + 0x60 + 0x48 * i, e)
        return node

    if len(entries) <= 11:
        root = leaf(entries)
        m.memory.write(root, 8, 0)
        return (MAP_NONE, root, 0, len(entries))
    leaves, seps, i = [], [], 0
    while i < len(entries):
        chunk = entries[i:i + 6]
        i += 6
        leaves.append(chunk)
        if i < len(entries):
            seps.append(entries[i])
            i += 1
    if len(seps) == len(leaves):
        seps, extra = seps[:-1], seps[-1]
        leaves[-1] = leaves[-1] + [extra]
    root = heap.take(H_INTERNAL, False)
    m.memory.write(root, 8, 0)
    m.memory.write(root + 0x37A, 2, len(seps))
    for i, e in enumerate(seps):
        m.memory.write(root + 8 + 8 * i, 8, e["h"])
        write_value(heap, root + 0x60 + 0x48 * i, e)
    for i, chunk in enumerate(leaves):
        node = leaf(chunk)
        m.memory.write(node, 8, root)
        m.memory.write(node + 0x378, 2, i)
        m.memory.write(root + 0x380 + 8 * i, 8, node)
    return (MAP_NONE, root, 1, len(entries))


def write_vset(heap, members):
    """BTreeSet<[u8; 20]> {root, height, len}: keys +8 stride 0x14, parent +0, parent_idx u16 +0xe4,
    len u16 +0xe6, edges +0xe8 (internal nodes). One level up to 11 keys, two levels above."""
    m = heap.m
    holder = heap.take(0x18, False)
    keys = sorted(addr20(n) for n in members)

    def node(chunk, internal):
        at = heap.take(V_INTERNAL if internal else V_LEAF, False)
        m.memory.write(at, 8, 0)
        m.memory.write(at + 0xE6, 2, len(chunk))
        for i, k in enumerate(chunk):
            m.memory.put_bytes(at + 8 + 0x14 * i, k)
        return at
    if not keys:
        write_words(m, holder, (0, 0, 0))
    elif len(keys) <= 11:
        write_words(m, holder, (node(keys, False), 0, len(keys)))
    else:
        leaves, seps, i = [], [], 0
        while i < len(keys):
            leaves.append(keys[i:i + 6])
            i += 6
            if i < len(keys):
                seps.append(keys[i])
                i += 1
        if len(seps) == len(leaves):
            seps, extra = seps[:-1], seps[-1]
            leaves[-1] = leaves[-1] + [extra]
        root = node(seps, True)
        for j, chunk in enumerate(leaves):
            leaf = node(chunk, False)
            m.memory.write(leaf, 8, root)
            m.memory.write(leaf + 0xE4, 2, j)
            m.memory.write(root + 0xE8 + 8 * j, 8, leaf)
        write_words(m, holder, (root, 1, len(keys)))
    ref = heap.take(8, False)
    m.memory.write(ref, 8, holder)
    return ref


def moment(n):
    return (0x6000_0000 + 1000 * n, 100 + n)


def write_schedule(heap, heights):
    m = heap.m

    def row(at, h):
        secs, nanos = moment(h % 1000)
        m.memory.write(at, 8, h)
        m.memory.write(at + 8, 8, secs)
        m.memory.write(at + 0x10, 4, nanos)
        m.memory.write(at + 0x14, 4, 0x5C5C5C5C)
    return write_flat(heap, sorted(heights), 0x18, row)


# ------------------------------------------------------------------ reading results

def read_map(m, words, stride, key_size, leaf_len, leaf_vals, val_stride, val_size, edges):
    cap, ptr, head, length = words
    rows, storage = [], set()
    if cap != MAP_NONE:
        if cap:
            storage.add(ptr)
        for i in range(length):
            at = ptr + ((head + i) % cap) * stride
            rows.append((m.memory.read(at, key_size), m.memory.bytes_at(at + 8, val_size)))
        return "flat", rows, storage

    def walk(node, level):
        storage.add(node)
        n = m.memory.read(node + leaf_len, 2)
        for i in range(n + 1):
            if level:
                walk(m.memory.read(node + edges + 8 * i, 8), level - 1)
            if i < n:
                rows.append((m.memory.read(node + 8 + 8 * i, 8), m.memory.bytes_at(node + leaf_vals + val_stride * i, val_size)))
    if ptr:
        walk(ptr, head)
    if len(rows) != length:
        raise x.Halt("b-tree length word %d != %d rows" % (length, len(rows)))
    return "btree", rows, storage


def read_heights(m, words):
    return read_map(m, words, 0x50, 8, 0x37A, 0x60, 0x48, 0x48, 0x380)


def read_schedule(m, words):
    # B-tree form of the schedule: keys +8, values +0x60 stride 0x10, len +0x10a? Not reached by
    # the cases (the schedule stays below 32 rows); refuse it rather than guess.
    if words[0] == MAP_NONE:
        raise x.Halt("schedule in b-tree form")
    return read_map(m, words, 0x18, 8, 0, 0, 0, 0x10, 0)


def run_body(image, entry, case, machine, real, slots_real):
    m = machine
    m.memory.reset()
    m.memory.statics.clear()
    heap = Heap(m)
    heap.case = case
    m.slots = {}
    m.memory.statics.update(slots_real)
    for i, (slot, role) in enumerate(GOT.items()):
        m.memory.statics[slot] = FAKE + 0x10 * i
        m.slots[FAKE + 0x10 * i] = getattr(heap, role)
    m.memory.statics[ONCE_STATE] = case.get("once", 0)
    m.real = real
    m.calls = {STAKE: heap.stake}
    tracker = heap.take(0xB8, False)
    for i in range(0xB8):
        m.memory.write(tracker + i, 1, 0xC0 ^ i)
    m.memory.write(tracker + 0x38, 8, struct.unpack("<Q", struct.pack("<d", case["fraction"]))[0])
    m.memory.write(tracker + 0x40, 8, struct.unpack("<Q", struct.pack("<d", case.get("prune_fraction", 0.0)))[0])
    m.memory.write(tracker + 0x80, 8, case["wm"])
    m.memory.write(tracker + 0x90, 1, case.get("sealed", 0))
    m.memory.write(tracker + 0x91, 1, 1)
    m.memory.put_bytes(tracker + 0x92, digest(BOUNDARY_DIGEST))
    heap.tag = "storage"
    entries = case["entries"]
    if case["form"] == "btree":
        words = write_height_btree(heap, entries)
    else:
        def row(at, e):
            m.memory.write(at, 8, e["h"])
            write_value(heap, at + 8, e)
        words = write_flat(heap, entries, 0x50, row, case.get("wrap", 0), case.get("spare", 0))
    write_words(m, tracker + 0x18, words)
    heap.tag = "schedule"
    write_words(m, tracker + 0x60, write_schedule(heap, case["scheduled"]))
    heap.tag = "fixed"
    before = m.memory.bytes_at(tracker, 0xB8)
    ctx = heap.take(0x70, False)
    for i in range(0x70):
        m.memory.write(ctx + i, 1, 0x3C ^ i)
    m.memory.write(ctx + 0x10, 8, case["seal_at"])
    secs, nanos = case["now"]
    m.memory.write(ctx + 0x60, 8, secs)
    m.memory.write(ctx + 0x68, 4, nanos)
    stake = heap.take(0x60, False)
    m.memory.write(stake + 0x58, 8, 0xE90C)
    ref = write_vset(heap, case["vset"])
    setup_live = dict(heap.live)
    m.steps = 0
    m.rows = None
    try:
        m.run(entry, {x.RDI: tracker, x.RSI: ctx, x.RDX: stake, x.RCX: ref})
    except (x.Halt, x.EvidenceError, x.Panicked) as err:
        return {"halt": str(err)}
    except (KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
        # Only mutated bodies reach this (fixtures out of range); a real run never does.
        return {"halt": "%s: %s" % (type(err).__name__, err)}
    after = m.memory.bytes_at(tracker, 0xB8)
    try:
        hform, hrows, hstorage = read_heights(m, tuple(m.memory.read(tracker + 0x18 + 8 * i, 8) for i in range(4)))
        sform, srows, sstorage = read_schedule(m, tuple(m.memory.read(tracker + 0x60 + 8 * i, 8) for i in range(4)))
    except x.Halt as err:
        return {"halt": str(err)}
    heights = []
    for h, val in hrows:
        sel = None if val[0x20] else DIGEST_ID.get(val[0x21:0x41], -1)
        heights.append((h, sel))
    schedule = [(h, struct.unpack_from("<QI", val, 0)) for h, val in srows]
    code_live = {p for p in heap.live if p >= CODE_BASE}
    kept = {h for h, _ in hrows}
    return {
        "heights": heights,
        "schedule": schedule,
        "watermark": struct.unpack_from("<Q", after, 0x80)[0],
        "seal": (after[0x90], after[0x91]),
        "boundary_digest_kept": after[0x92:0xB2] == before[0x92:0xB2],
        "other_bytes_unchanged": (before[:0x18] == after[:0x18] and before[0x38:0x60] == after[0x38:0x60]
                                  and before[0x88:0x90] == after[0x88:0x90]),
        "producer_rows": m.rows,
        "stake_calls": heap.stake_calls,
        "once_calls": heap.once_calls,
        "dealloc_errors": heap.errors,
        "code_live_is_map_storage": code_live <= (hstorage | sstorage),
        "row_allocations_follow_rows": all((p in heap.live) == (tag[1] in kept)
                                           for p, tag in heap.owner.items() if isinstance(tag, tuple)),
        "borrowed_inputs_live": all(p in heap.live for p, tag in heap.owner.items() if tag == "fixed"),
        "steps": m.steps,
    }


def logical(result):
    if "halt" in result:
        return result
    return {k: v for k, v in result.items() if k != "steps"}


# ------------------------------------------------------------------ reconstruction

def model(case, variant=None):
    """Recheck: the producer selects, in height order, the first candidate (digest order) of each
    pending height whose 32-byte signers pass the stake check and whose 20-byte signers pass the
    count gate; then each selected height raises the watermark, is (re)scheduled at ctx+0x60, seals
    when equal to ctx+0x10 and prunes the height map below height.saturating_sub(50_000)."""
    vs = set(case["vset"])
    frac = case["fraction"]
    weights, total = case["weights"], case["total"]
    entries = sorted(case["entries"], key=lambda e: e["h"])
    sel = {e["h"]: e["sel"] for e in entries}
    stake_calls, rows = [], []
    for e in entries:
        if e["sel"] is not None and variant != "recheck_selected":
            continue
        cands = sorted(e["cands"], key=lambda c: digest(c["digest"]), reverse=(variant == "last_digest_first"))
        for c in cands:
            long_ids = tuple(sorted(set(c["long"])))
            stake_calls.append((0xE90C, long_ids))
            if not 2 * total < 3 * sum(weights.get(i, 0) for i in long_ids):
                continue
            if variant == "no_count_gate" or frac == 0.0:
                ok = True
            else:
                short = set(c["short"]) if variant == "count_all_short" else set(c["short"]) & vs
                n, size = float(len(short)), float(len(vs))
                ok = n >= size * frac if variant == "count_ge" else n > size * frac
            if ok:
                sel[e["h"]] = c["digest"]
                rows.append((e["h"], c["digest"], tuple(sorted(c["long"])), tuple(sorted(c["short"]))))
                break
    wm = case["wm"]
    seal = (case.get("sealed", 0), 1)
    schedule = {h: moment(h % 1000) for h in case["scheduled"]}
    kept = set(sel)
    for h, _, _, _ in rows:
        wm = max(wm, h)
        if not (variant == "keep_old_time" and h in schedule):
            schedule[h] = tuple(case["now"])
        if (wm if variant == "seal_on_watermark" else h) == case["seal_at"]:
            seal = (1, 0)
        cutoff = max(0, (wm if variant == "cutoff_from_watermark" else h) - WINDOW)
        kept = {k for k in kept if k >= cutoff}
        if variant == "prune_schedule":
            schedule = {k: v for k, v in schedule.items() if k >= cutoff}
    return {
        "heights": [(h, sel[h]) for h in sorted(kept)],
        "schedule": sorted(schedule.items()),
        "watermark": wm,
        "seal": seal,
        "producer_rows": rows,
        "stake_calls": stake_calls,
    }


VARIANTS = ("last_digest_first", "recheck_selected", "no_count_gate", "count_all_short", "count_ge",
            "keep_old_time", "seal_on_watermark", "cutoff_from_watermark", "prune_schedule")
CHECKED = ("heights", "schedule", "watermark", "seal", "producer_rows", "stake_calls")


def check(case, result, variant=None):
    if "halt" in result:
        return False
    want = model(case, variant)
    got = {k: [tuple(r) if isinstance(r, list) else r for r in result[k]] if isinstance(result[k], list) else result[k]
           for k in CHECKED}
    got["schedule"] = [(h, tuple(v)) for h, v in result["schedule"]]
    got["seal"] = tuple(result["seal"])
    return (all(got[k] == want[k] for k in CHECKED) and result["once_calls"] == case.get("once", 0) * len(want["producer_rows"])
            and result["boundary_digest_kept"] and result["other_bytes_unchanged"] and not result["dealloc_errors"]
            and result["code_live_is_map_storage"] and result["row_allocations_follow_rows"]
            and result["borrowed_inputs_live"])


# ------------------------------------------------------------------ cases

FRACTIONS = (0.0, -0.0, 0.5, 1.0, 1.0 / 3.0, float("nan"))


def cases():
    import random
    rng = random.Random(3923)
    out = []
    # Hand-made: the prune of a later row removes earlier heights but never the schedule.
    base = {"form": "flat", "fraction": 0.5, "wm": 7, "now": (11, 22), "vset": [1, 2, 3],
            "weights": {1: 1, 2: 1, 3: 1}, "total": 3, "once": 0}
    two = [{"h": 5, "sel": None, "cform": "flat", "cands": [{"digest": 1, "long": [1], "short": [1]},
                                                             {"digest": 2, "long": [1, 2, 3], "short": [1, 2]}]},
           {"h": 9, "sel": 4, "cform": "flat", "cands": [{"digest": 4, "long": [1, 2, 3], "short": [1, 2, 3]}]},
           {"h": 60_010, "sel": None, "cform": "btree", "cands": [{"digest": 3, "long": [2, 3, 1], "short": [3, 2]}]}]
    for seal_at in (5, 9, 60_010, 4):
        for scheduled in ([], [3], [5], [3, 5, 60_010]):
            for form in ("flat", "btree"):
                out.append(dict(base, form=form, seal_at=seal_at, scheduled=scheduled, entries=two))
    out.append(dict(base, seal_at=5, scheduled=[3], entries=two, once=1))
    # Count-gate edges: the stake check passes (all weight signs), vset {1,2,3}.
    for frac in FRACTIONS:
        for overlap in range(4):
            for extra in (0, 2):
                short = list(range(1, 1 + overlap)) + [9 + k for k in range(extra)]
                out.append(dict(base, fraction=frac, seal_at=7, scheduled=[], entries=[
                    {"h": 7, "sel": None, "cform": "flat", "cands": [{"digest": 11, "long": [1, 2, 3], "short": short},
                                                                      {"digest": 12, "long": [1, 2, 3], "short": [1, 2, 3, 4]}]}]))
    # Generated grid.
    for n in range(300):
        nh = rng.choice((0, 1, 2, 3, 5, 8, 13))
        hs = sorted(rng.sample(range(1, 200_000), nh)) if n % 3 else sorted(rng.sample(range(0, 40), nh))
        if n % 17 == 0:
            hs = sorted(set(hs + [U64, U64 - 1]))[:max(nh, 2)]
        entries, did = [], 0
        big = n % 5 == 2
        for h in hs:
            cands = []
            for _ in range(rng.choice((0, 1, 1, 2, 3))):
                did += 1
                cands.append({"digest": (did * 37 + n) % 250,
                              "long": rng.sample(range(8), rng.choice((0, 2, 4, 5, 6, 7, 8))),
                              "short": rng.sample(range(24), rng.choice((0, 1, 2, 3, 5, 12, 16) if big else (0, 1, 2, 3, 4))),
                              "wrap": rng.randint(0, 2), "spare": rng.randint(0, 1)})
            uniq = {}
            for c in cands:
                uniq.setdefault(c["digest"], c)
            cands = list(uniq.values())
            selected = rng.random() < 0.2
            entries.append({"h": h, "sel": (cands[0]["digest"] if cands else 7) if selected else None,
                            "cands": cands, "cform": rng.choice(("flat", "flat", "btree"))})
        weights = {k: rng.randint(0, 5) for k in range(8)}
        vset = rng.sample(range(24), rng.choice((0, 2, 5, 12, 20) if big else (0, 1, 3, 6)))
        pend = [e["h"] for e in entries]
        scheduled = sorted(set(rng.sample(pend, min(len(pend), rng.randint(0, 2))) + rng.sample(range(0, 300), rng.randint(0, 3))))
        sealable = pend + [0, 1]
        out.append({
            "form": "btree" if n % 4 == 3 else "flat", "wrap": n % 3, "spare": n % 2,
            "fraction": FRACTIONS[n % len(FRACTIONS)], "prune_fraction": (0.0, 0.5)[n % 2],
            "wm": rng.choice((0, 3, 100_000, 1 << 63, U64)), "now": (1000 + n, n % 7),
            "vset": vset, "weights": weights, "total": sum(weights.values()) + rng.choice((0, 0, 1)),
            "seal_at": rng.choice(sealable), "sealed": rng.choice((0, 1)), "scheduled": scheduled,
            "once": int(n % 23 == 5), "entries": entries,
        })
    return out


# ------------------------------------------------------------------ static facts

def twin_shape(image, a, b):
    """Instruction-by-instruction comparison of two FDE bodies: count the instructions whose bytes
    differ, and require each to be a rel32 call/jump or a rip-relative operand of equal size."""
    sa, ea = image.exact_fde(a)
    sb, eb = image.exact_fde(b)
    ra, rb = x.decode_range(image, sa, ea), x.decode_range(image, sb, eb)
    if ea - sa != eb - sb or len(ra) != len(rb):
        return {"equal_length": False}
    differ = {"rel32_target": 0, "rip_displacement": 0}
    for p, q in zip(ra, rb):
        if p.data == q.data:
            continue
        if p.size != q.size or p.op != q.op:
            return {"equal_length": True, "shape_equal": False, "first": "%#x" % p.va}
        if p.op in ("call", "jmp", "jcc") and p.target - p.va == q.target - q.va:
            return {"equal_length": True, "shape_equal": False, "first": "%#x" % p.va}
        differ["rel32_target" if p.op in ("call", "jmp", "jcc") else "rip_displacement"] += 1
    return {"equal_length": True, "shape_equal": True, "bytes": ea - sa, "instructions": len(ra),
            "differing_instructions": differ}


def direct_calls(image, start):
    s, e = image.exact_fde(start)
    return ["%#x" % r.target for r in x.decode_range(image, s, e) if r.op == "call" and r.target is not None]


def jcc_sites(image, start):
    s, e = image.exact_fde(start)
    out = []
    for r in x.decode_range(image, s, e):
        if r.op == "jcc":
            out.append((r.va, r.va if r.data[0] != 0x0F else r.va + 1, r.data[0] if r.data[0] != 0x0F else r.data[1]))
    return out


def outcome(result):
    if "halt" in result:
        return "halt"
    return "%d/%d/%s" % (len(result["producer_rows"]), len(result["heights"]), "".join(map(str, result["seal"])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    real = frozenset(image.starts) - {STAKE}
    slots_real = real_slots(image)
    grid = cases()
    machines = {b: Machine(image) for b in BODIES}
    rows, mismatches, copy_diffs, halts, seen = [], 0, 0, 0, {b: set() for b in BODIES}
    firsts = []
    totals = {"producer_rows": 0, "stake_calls": 0, "pruned_heights": 0, "schedule_kept_below_cutoff": 0,
              "seals": 0, "replaced_schedule": 0}
    for n, case in enumerate(grid):
        res = {}
        for b in BODIES:
            m = machines[b]
            m.seen = set()
            res[b] = run_body(image, b, case, m, real, slots_real)
            seen[b] |= m.seen
        first = res[FIRST]
        firsts.append(first)
        halts += "halt" in first
        ok = check(case, first)
        mismatches += not ok
        same = logical(res[FIRST]) == logical(res[0x5AFA5D0])
        copy_diffs += not same
        if "halt" not in first:
            pr = first["producer_rows"]
            totals["producer_rows"] += len(pr)
            totals["stake_calls"] += len(first["stake_calls"])
            totals["pruned_heights"] += len(case["entries"]) - len(first["heights"])
            totals["seals"] += tuple(first["seal"]) == (1, 0)
            if pr:
                cut = max(0, max(r[0] for r in pr) - WINDOW)
                totals["schedule_kept_below_cutoff"] += sum(1 for h, _ in first["schedule"] if h < cut)
                totals["replaced_schedule"] += sum(1 for r in pr if r[0] in case["scheduled"])
        rows.append("\t".join(str(v) for v in (
            n, case["form"], len(case["entries"]), case["fraction"], len(case["vset"]),
            ",".join(str(r[0]) for r in first.get("producer_rows", [])),
            ",".join("%d:%s" % (h, "-" if d is None else d) for h, d in first.get("heights", [])),
            ",".join(str(h) for h, _ in first.get("schedule", [])), outcome(first), int(ok), int(same))))
    negatives = {}
    for v in VARIANTS:
        negatives[v] = sum(1 for case, r in zip(grid, firsts) if not check(case, r, v))
    # Mutation: flip each conditional jump of 0x5afa3b0 and of its producer 0x5373e40.
    sample = [i for i in range(len(grid)) if i % 3 == 0 or i < 81]
    mutants = []
    for start in (FIRST, BODIES[FIRST]["producer"]):
        for va, at, opcode in jcc_sites(image, start):
            m = Machine(image, {at: opcode ^ 1})
            killed = 0
            for i in sample:
                if not check(grid[i], run_body(image, FIRST, grid[i], m, real, slots_real)):
                    killed += 1
            mutants.append({"body": "%#x" % start, "va": "%#x" % va, "reached": va in seen[FIRST],
                            "killed_cases": killed})
    summary = {
        "target_sha256": x.SHA256,
        "bodies": {"%#x" % b: {"fde": ["%#x" % v for v in image.exact_fde(b)], "direct_calls": direct_calls(image, b),
                               "instructions": len(x.decode_range(image, *image.exact_fde(b))),
                               "instructions_reached": len([v for v in seen[b] if image.exact_fde(b)[0] <= v < image.exact_fde(b)[1]]),
                               "producer_instructions_reached": len([v for v in seen[b] if image.exact_fde(c["producer"])[0] <= v < image.exact_fde(c["producer"])[1]]),
                               "body_sha256": hashlib.sha256(bytes(image.blob[image.offset(b):image.offset(b) + image.exact_fde(b)[1] - b])).hexdigest()}
                   for b, c in BODIES.items()},
        "twin_shape": {"0x5afa3b0~0x5afa5d0": twin_shape(image, 0x5AFA3B0, 0x5AFA5D0),
                       "0x5373e40~0x5374b70": twin_shape(image, 0x5373E40, 0x5374B70)},
        "cases": len(grid),
        "mismatches_vs_model": mismatches,
        "copy_disagreements": copy_diffs,
        "halts": halts,
        "totals": totals,
        "negative_controls_caught_cases": negatives,
        "mutation_sample_cases": len(sample),
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed_cases"]),
                    "survived_reached": [r["body"] + ":" + r["va"] for r in mutants if r["reached"] and not r["killed_cases"]],
                    "unreached": [r["body"] + ":" + r["va"] for r in mutants if not r["reached"]]},
    }
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "cases.tsv": "case\tform\trows\tfraction\tvset\tselected\theights_after\tschedule_after\toutcome\tmodel_ok\tcopies_equal\n"
                     + "\n".join(rows) + "\n",
        "mutants.tsv": "body\tva\treached\tkilled_cases_of_%d\n" % len(sample)
                       + "\n".join("%s\t%s\t%d\t%d" % (r["body"], r["va"], r["reached"], r["killed_cases"]) for r in mutants) + "\n",
    }
    status = 0
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            print("differs: %s" % name)
            status = 1
    print(json.dumps({k: summary[k] for k in ("cases", "mismatches_vs_model", "copy_disagreements", "halts", "totals",
                                               "negative_controls_caught_cases", "mutants")}, indent=1, sort_keys=True))
    if mismatches or copy_diffs or halts or not all(negatives.values()):
        status = 1
    if not all(t.get("shape_equal") for t in summary["twin_shape"].values()):
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
