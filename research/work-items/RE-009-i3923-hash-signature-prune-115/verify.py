#!/usr/bin/env python3
"""RE-009 #3923: execute the four hash-signature prune bodies of node #115.

The prune is called from the record bodies (0x5afa7f0 / 0x5afadd0) and the outlined
steps (0x27605d0 / 0x27604d0) as `prune(out, tracker, cutoff, &&vset, 0, &Location)`.
This script runs each of the four copies (0x5376540, 0x5376f80, 0x28ac490, 0x28aced0)
in the shared offline interpreter tools/x86_115.py with every direct callee executed
from the target bytes, and only the allocator, memcmp, memcpy and sort GOT slots
served by Python. The binary is never run. Standard library only.

    python3 -B research/work-items/RE-009-i3923-hash-signature-prune-115/verify.py [--write]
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

COPIES = (0x5376540, 0x5376F80, 0x28AC490, 0x28ACED0)
FIRST = COPIES[0]
BODY_LEN = 2619
# Direct callees per copy that the body reaches (rel32 census in the summary).
COMPARE_PC = 0x5376D4B          # ucomisd fraction, 1.0 - count/len in 0x5376540
SUPPORT_BLOCK = (0x5376873, 0x5376DA2)  # selected-row lookup and support count in 0x5376540
LOCATION = 0x64BC848            # line 184:22 record passed by 0x5afa7f0
GOT = {
    0x64DF480: "alloc", 0x64DF4A0: "dealloc", 0x64DF498: "fail", 0x64DF490: "fail",
    0x64E6AB0: "grow_one", 0x64DFB50: "memcmp", 0x64DF508: "memcpy", 0x64DF568: "memcpy", 0x64E4E08: "sort20",
    0x64DF4C0: "fail", 0x64DF6B8: "fail", 0x64DF830: "fail",
}
FAKE = 0x5100_0000
SETUP_BASE = x.HEAP_BASE + 0x1000
CODE_BASE = x.HEAP_BASE + 0x200000
MAP_NONE = 1 << 63              # L1Map niche: B-tree form
U64 = (1 << 64) - 1

# Node layouts (observed in the prune and its callees; see README).
H_LEAF, H_INTERNAL = 0x380, 0x3E0       # height map: keys +8 (u64), vals +0x60 (0x48), pidx +0x378, len +0x37a, edges +0x380
C_LEAF = 0x430                          # candidate map: vals +0 (0x40), keys +0x2c0 ([u8;32]), pidx +0x428, len +0x42a
V_LEAF = 0xE8                           # validator set: keys +8 ([u8;20]), len +0xe6


class Machine(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.probe = None

    def step(self, row):
        if row.va == COMPARE_PC and self.probe is not None:
            self.probe.append((self.memory.read(self.regs[x.RSP] + 0x100, 8), self.regs[x.RBX],
                               struct.unpack("<d", struct.pack("<Q", self.xmm[0] & U64))[0],
                               struct.unpack("<d", struct.pack("<Q", self.xmm[1] & U64))[0]))
        return super().step(row)


class Heap:
    def __init__(self, m):
        self.m = m
        self.setup_next = SETUP_BASE
        self.code_next = CODE_BASE
        self.live = {}
        self.owner = {}
        self.tag = "fixed"
        self.log = []
        self.errors = []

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

    # GOT slot services
    def alloc(self, m):
        m.regs[x.RAX] = self.take(m.regs[x.RDI], True)
        self.log.append(("alloc", m.regs[x.RDI]))

    def dealloc(self, m):
        ptr, size = m.regs[x.RDI], m.regs[x.RSI]
        self.log.append(("dealloc", size))
        if self.live.get(ptr) != size:
            self.errors.append("dealloc %#x size %#x (live %r)" % (ptr, size, self.live.get(ptr)))
        self.live.pop(ptr, None)

    def grow_one(self, m):
        vec = m.regs[x.RDI]
        cap, ptr = m.memory.read(vec, 8), m.memory.read(vec + 8, 8)
        new = max(4, cap * 2)
        at = self.take(new * 8, True)
        if cap:
            m.memory.copy(at, ptr, cap * 8)
            self.live.pop(ptr, None)
        m.memory.write(vec, 8, new)
        m.memory.write(vec + 8, 8, at)
        self.log.append(("grow_one", cap))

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
        # Serves memcpy and memmove: the source is read whole before the write.
        if m.regs[x.RDX]:
            m.memory.copy(m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def sort20(self, m):
        base, n = m.regs[x.RDI], m.regs[x.RSI]
        rows = sorted(m.memory.bytes_at(base + 20 * i, 20) for i in range(n))
        m.memory.put_bytes(base, b"".join(rows))

    def fail(self, m):
        raise x.Halt("panic or alloc-error slot reached")


def addr20(n):
    return bytes([0x10 + n, 0xA0]) + bytes((n * 13 + j * 29) & 0xFF for j in range(18))


def digest(n):
    return bytes((0x31 * j + 7 * n + 5) & 0xFF for j in range(32))


# ------------------------------------------------------------------ fixtures

def write_flat(heap, rows, stride, writer, wrap, spare):
    """VecDeque-backed L1Map words {cap, ptr, head, len}; rows written by `writer(at, row)`."""
    m = heap.m
    cap = len(rows) + spare
    if cap == 0:
        return (0, 8, 0, 0)
    buf = heap.take(cap * stride, False)
    head = wrap % cap if wrap else 0
    for i, row in enumerate(rows):
        writer(buf + ((head + i) % cap) * stride, row)
    return (cap, buf, head, len(rows))


def write_words(m, at, words):
    for i, w in enumerate(words):
        m.memory.write(at + 8 * i, 8, w)


def write_candidate(heap, at, cand):
    """0x40-byte candidate: +0 keys32 map (empty), +0x20 keys20 map of 0x60-byte rows."""
    m = heap.m
    write_words(m, at, (0, 8, 0, 0))

    def signer(row_at, n):
        m.memory.put_bytes(row_at, addr20(n))
        m.memory.put_bytes(row_at + 0x14, bytes((0x5A + n + j) & 0xFF for j in range(0x4C)))
    write_words(m, at + 0x20, write_flat(heap, cand["signers"], 0x60, signer, cand.get("wrap", 0), cand.get("spare", 0)))


def write_candidates(heap, at, cands, form):
    """The 0x48-byte height value's first 0x20 bytes: map digest -> candidate."""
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
    write_words(m, at, write_flat(heap, cands, 0x60, row, 0, 0))


def write_value(heap, at, entry):
    m = heap.m
    saved, heap.tag = heap.tag, ("row", entry["h"])
    write_candidates(heap, at, entry["cands"], entry["cform"])
    heap.tag = saved
    m.memory.write(at + 0x20, 1, entry["sel"])
    m.memory.put_bytes(at + 0x21, digest(entry["digest"]))
    m.memory.put_bytes(at + 0x41, bytes([0x77] * 7))


def write_height_btree(heap, entries):
    """B-tree form of the height map, one or two levels. Returns map words."""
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
    m = heap.m
    holder = heap.take(0x18, False)
    keys = sorted(addr20(n) for n in members)
    if not keys:
        write_words(m, holder, (0, 0, 0))
    else:
        node = heap.take(V_LEAF, False)
        m.memory.write(node, 8, 0)
        m.memory.write(node + 0xE6, 2, len(keys))
        for i, k in enumerate(keys):
            m.memory.put_bytes(node + 8 + 0x14 * i, k)
        write_words(m, holder, (node, 0, len(keys)))
    ref = heap.take(8, False)
    m.memory.write(ref, 8, holder)
    return ref


# ------------------------------------------------------------------ reading results

def read_height_map(m, words):
    """Return [(height, value bytes)] in key order and the set of storage allocations."""
    cap, ptr, head, length = words
    rows, storage = [], set()
    if cap != MAP_NONE:
        if cap:
            storage.add(ptr)
        for i in range(length):
            at = ptr + ((head + i) % cap) * 0x50
            rows.append((m.memory.read(at, 8), m.memory.bytes_at(at + 8, 0x48)))
        return "flat", rows, storage
    root, height = ptr, head

    def walk(node, level):
        storage.add(node)
        n = m.memory.read(node + 0x37A, 2)
        for i in range(n + 1):
            if level:
                walk(m.memory.read(node + 0x380 + 8 * i, 8), level - 1)
            if i < n:
                rows.append((m.memory.read(node + 8 + 8 * i, 8), m.memory.bytes_at(node + 0x60 + 0x48 * i, 0x48)))
    if root:
        walk(root, height)
    if len(rows) != length:
        raise x.Halt("b-tree length word %d != %d rows" % (length, len(rows)))
    return "btree", rows, storage


def run_copy(image, entry, case, machine=None, probe=False):
    m = machine or Machine(image)
    m.memory.reset()
    m.memory.statics.clear()
    heap = Heap(m)
    m.slots = {}
    for i, (slot, role) in enumerate(GOT.items()):
        m.memory.statics[slot] = FAKE + 0x10 * i
        m.slots[FAKE + 0x10 * i] = getattr(heap, role)
    m.real = frozenset(image.starts)
    m.probe = [] if probe else None
    tracker = heap.take(0xB8, False)
    for i in range(0xB8):
        m.memory.write(tracker + i, 1, 0xC0 ^ i)
    m.memory.write(tracker + 0x40, 8, struct.unpack("<Q", struct.pack("<d", case["fraction"]))[0])
    entries = case["entries"]
    heap.tag = "storage"
    if case["form"] == "btree":
        words = write_height_btree(heap, entries)
    else:
        def row(at, e):
            m.memory.write(at, 8, e["h"])
            write_value(heap, at + 8, e)
        words = write_flat(heap, entries, 0x50, row, case.get("wrap", 0), case.get("spare", 0))
    write_words(m, tracker + 0x18, words)
    heap.tag = "fixed"
    _, before_rows, _ = read_height_map(m, words)
    before = m.memory.bytes_at(tracker, 0xB8)
    ref = write_vset(heap, case["vset"])
    setup_live = dict(heap.live)
    out = heap.take(0x18, False)
    write_words(m, out, (0xEEEE, 0xEEEE, 0xEEEE))
    m.steps = 0
    try:
        ret = m.run(entry, {x.RDI: out, x.RSI: tracker, x.RDX: case["cutoff"], x.RCX: ref, x.R8: 0}, stack=(LOCATION,))
    except (x.Halt, x.EvidenceError) as err:
        return {"halt": str(err)}
    after = m.memory.bytes_at(tracker, 0xB8)
    cap, ptr, length = (m.memory.read(out + 8 * i, 8) for i in range(3))
    removed = [m.memory.read(ptr + 8 * i, 8) for i in range(length)]
    new_words = tuple(m.memory.read(tracker + 0x18 + 8 * i, 8) for i in range(4))
    form, kept, storage = read_height_map(m, new_words)
    # Allocation accounting: what the case set up for kept rows must still be live with the
    # same value bytes; everything else the case set up (old storage, removed rows) is freed.
    kept_keys = {h for h, _ in kept}
    still = {p for p in setup_live if p in heap.live}
    code_live = {p for p in heap.live if p >= CODE_BASE}
    expect_code = set(storage) | ({ptr} if cap else set())
    removed_set = set(removed)
    rows_ok = all((p in heap.live) == (tag[1] not in removed_set)
                  for p, tag in heap.owner.items() if isinstance(tag, tuple))
    storage_ok = all(p not in heap.live or p in storage for p, tag in heap.owner.items() if tag == "storage")
    fixed_ok = all(p in heap.live for p, tag in heap.owner.items() if tag == "fixed")
    expected_counts, intersection_counts = [], []
    vs = set(case["vset"])
    if case["fraction"] != 0.0 and vs:
        for e in entries:
            if e["h"] < case["cutoff"] and e["sel"] == 0:
                for c in e["cands"]:
                    if c["digest"] == e["digest"]:
                        expected_counts.append((len(vs - set(c["signers"])), len(vs)))
                        intersection_counts.append((len(vs & set(c["signers"])), len(vs)))
    result = {
        "ret_is_out": ret == out,
        "removed": removed,
        "removed_cap": cap,
        "kept": [h for h, _ in kept],
        "kept_values_equal": all(v == dict(before_rows)[h] for h, v in kept),
        "kept_form": form,
        "outside_map_unchanged": before[:0x18] == after[:0x18] and before[0x38:] == after[0x38:],
        "dealloc_errors": heap.errors,
        "freed_setup": sorted(p - SETUP_BASE for p in setup_live if p not in heap.live),
        "code_live_is_new_map_and_out": code_live == {p for p in expect_code if p >= CODE_BASE},
        "row_allocations_follow_rows": rows_ok,
        "old_storage_freed_or_reused": storage_ok,
        "borrowed_inputs_live": fixed_ok,
        "expected_counts": expected_counts,
        "intersection_counts": intersection_counts,
        "kept_rows": len(kept_keys),
        "setup_still_live": len(still),
        "steps": m.steps,
    }
    if probe:
        result["compare"] = m.probe
    return result


def logical(result):
    """The observable part compared across copies and against the model."""
    if "halt" in result:
        return result
    keys = ("ret_is_out", "removed", "removed_cap", "kept", "kept_values_equal", "outside_map_unchanged",
            "dealloc_errors", "freed_setup", "code_live_is_new_map_and_out", "row_allocations_follow_rows",
            "old_storage_freed_or_reused", "borrowed_inputs_live")
    return {k: result[k] for k in keys}


# ------------------------------------------------------------------ cases and model

def cases():
    out = []
    shapes = [[], [7], [3, 9], [1, 2, 3, 4, 5], [10 * i + 5 for i in range(11)], [4 * i + 2 for i in range(19)],
              [3 * i + 1 for i in range(76)]]
    for hs in shapes:
        cuts = sorted({0, 1, 50_000, U64} | {h + d for h in hs for d in (-1, 0, 1) if 0 <= h + d <= U64})
        if len(hs) > 40:
            # around the 31-entry flat limit on either side, both ends and the middle
            cuts = sorted({0, 1, U64} | {hs[i] + d for i in (0, 1, 30, 31, 32, 38, 44, 45, 46, 74, 75) for d in (0, 1)})
        for form, wrap, spare in (("flat", 0, 0), ("flat", 3, 2), ("btree", 0, 0)):
            if form == "btree" and len(hs) > 11 + 12 * 7:
                continue
            for cut in cuts:
                entries = []
                for i, h in enumerate(hs):
                    sel = (h + cut) % 3 == 0
                    cands = []
                    if i % 2 == 0:
                        cands.append({"digest": h, "signers": [(h + j) % 6 for j in range(i % 4)], "wrap": i % 2})
                    if i % 3 == 1:
                        cands.append({"digest": h + 100, "signers": [1, 2]})
                    entries.append({"h": h, "sel": 0 if sel else 1, "digest": h if i % 4 != 3 else h + 200,
                                    "cands": cands, "cform": "btree" if i % 5 == 4 else "flat"})
                out.append({"form": form, "wrap": wrap, "spare": spare, "cutoff": cut, "entries": entries,
                            "fraction": (0.0, 0.5, 1.0)[cut % 3], "vset": [(cut + k) % 6 for k in range(cut % 4)]})
    return out


def model(case, variant=None):
    """Reconstruction: keep heights >= cutoff, return the others in key order."""
    hs = [e["h"] for e in case["entries"]]
    cut = case["cutoff"]
    if variant == "inclusive":
        removed = [h for h in hs if h <= cut]
    elif variant == "keep_low":
        removed = [h for h in hs if h >= cut]
    elif variant == "selected_survive":
        removed = [e["h"] for e in case["entries"] if e["h"] < cut and e["sel"] == 1]
    elif variant == "cutoff_minus_50000":
        removed = [h for h in hs if h < max(cut - 50_000, 0)]
    else:
        removed = [h for h in hs if h < cut]
    kept = [h for h in hs if h not in removed]
    if variant == "reversed":
        removed = removed[::-1]
    return removed, kept, len(removed)


VARIANTS = ("inclusive", "keep_low", "selected_survive", "cutoff_minus_50000", "reversed")


def check(case, result, variant=None):
    removed, kept, cap = model(case, variant)
    return (result.get("halt") is None and result["removed"] == removed and result["kept"] == kept
            and result["removed_cap"] == cap and result["ret_is_out"] and result["kept_values_equal"]
            and result["outside_map_unchanged"] and not result["dealloc_errors"]
            and result["code_live_is_new_map_and_out"] and result["row_allocations_follow_rows"]
            and result["old_storage_freed_or_reused"] and result["borrowed_inputs_live"])


def jcc_sites(image, start):
    sites = []
    va = start
    while va < start + BODY_LEN:
        row = x.decode(lambda a, n: image.blob[image.offset(a):image.offset(a) + n], va)
        if row.op == "jcc":
            first = image.blob[image.offset(va)]
            sites.append((va, va if first != 0x0F else va + 1))
        va = row.next
    return sites


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    for c in COPIES:
        s, e = image.exact_fde(c)
        if e - s != BODY_LEN:
            raise SystemExit("FDE of %#x is %d B" % (c, e - s))
    grid = cases()
    machines = {c: Machine(image) for c in COPIES}
    rows, mismatches, copy_diffs, halts = [], 0, 0, 0
    compares = []
    count_mismatch = 0
    intersection_caught = 0
    seen = set()
    for n, case in enumerate(grid):
        results = {}
        for c in COPIES:
            m = machines[c]
            m.seen = set()
            results[c] = run_copy(image, c, case, m, probe=(c == FIRST))
            if c == FIRST:
                seen |= m.seen
        first = results[FIRST]
        if "halt" in first:
            halts += 1
        ok = check(case, first)
        mismatches += not ok
        same = all(logical(results[c]) == logical(first) for c in COPIES[1:])
        copy_diffs += not same
        compares.extend(first.get("compare", []))
        observed = [(k, n) for k, n, _, _ in first.get("compare", [])]
        count_mismatch += observed != first.get("expected_counts")
        intersection_caught += observed != first.get("intersection_counts")
        rows.append("\t".join(str(v) for v in (
            n, case["form"], len(case["entries"]), case["cutoff"], ",".join(map(str, first.get("removed", []))),
            ",".join(map(str, first.get("kept", []))), first.get("kept_form", "-"), len(first.get("freed_setup", [])),
            first.get("steps", "-"), int(ok), int(same))))
    # The comparison the body computes for selected removed rows: (count, len, fraction, 1 - count/len).
    compare_ok = all(abs(t - (1.0 - k / n)) < 1e-12 for k, n, _, t in compares)
    negatives = {}
    for v in VARIANTS:
        caught = sum(1 for case in grid if not check(case, run_copy(image, FIRST, case, machines[FIRST]), v))
        negatives[v] = caught
    # Mutation: flip each conditional jump of 0x5376540; run a sample of the grid.
    sample = grid[::5]
    mutants = []
    for va, at in jcc_sites(image, FIRST):
        byte = image.blob[image.offset(at)]
        m = Machine(image, {at: byte ^ 1})
        reached = va in seen
        killed = 0
        for case in sample:
            res = run_copy(image, FIRST, case, m)
            if not check(case, res):
                killed += 1
        mutants.append({"va": "%#x" % va, "reached": reached, "killed_cases": killed})
    insn_total = 0
    va = FIRST
    while va < FIRST + BODY_LEN:
        row = x.decode(lambda a, n: image.blob[image.offset(a):image.offset(a) + n], va)
        insn_total += 1
        va = row.next
    summary = {
        "target_sha256": x.SHA256,
        "copies": ["%#x" % c for c in COPIES],
        "body_bytes": BODY_LEN,
        "body_sha256": {"%#x" % c: hashlib.sha256(image.blob[image.offset(c):image.offset(c) + BODY_LEN]).hexdigest()
                        for c in COPIES},
        "cases": len(grid),
        "mismatches_vs_model": mismatches,
        "copy_disagreements": copy_diffs,
        "halts": halts,
        "instructions": insn_total,
        "instructions_reached_0x5376540": len([v for v in seen if FIRST <= v < FIRST + BODY_LEN]),
        "support_comparisons_observed": len(compares),
        "support_count_mismatches": count_mismatch,
        "support_count_negative_control_intersection_caught_cases": intersection_caught,
        "support_comparison_is_one_minus_count_over_len": compare_ok,
        "support_comparison_outcomes": {"fraction_ge_threshold": sum(1 for _, _, f, t in compares if f >= t),
                                        "fraction_lt_threshold": sum(1 for _, _, f, t in compares if f < t)},
        "negative_controls_caught_cases": negatives,
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed_cases"]),
                    "survived_reached": [r["va"] for r in mutants if r["reached"] and not r["killed_cases"]],
                    "unreached": [r["va"] for r in mutants if not r["reached"]]},
        "survivors_inside_support_block": all(SUPPORT_BLOCK[0] <= int(r["va"], 16) < SUPPORT_BLOCK[1]
                                              for r in mutants if r["reached"] and not r["killed_cases"]),
    }
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "cases.tsv": "case\tform\trows\tcutoff\tremoved\tkept\tkept_form\tfreed_setup\tsteps\tmodel_ok\tcopies_equal\n"
                     + "\n".join(rows) + "\n",
        "mutants.tsv": "va\treached\tkilled_cases_of_%d\n" % len(sample)
                       + "\n".join("%s\t%d\t%d" % (r["va"], r["reached"], r["killed_cases"]) for r in mutants) + "\n",
    }
    status = 0
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            print("differs: %s" % name)
            status = 1
    print(json.dumps({k: summary[k] for k in ("cases", "mismatches_vs_model", "copy_disagreements", "halts",
                                               "instructions", "instructions_reached_0x5376540",
                                               "support_comparisons_observed", "negative_controls_caught_cases",
                                               "mutants")}, indent=1, sort_keys=True))
    if mismatches or copy_diffs or halts or count_mismatch or not intersection_caught or not compare_ok or not all(negatives.values()):
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
