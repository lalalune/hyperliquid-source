#!/usr/bin/env python3
"""RE-009 #3923: execute the #115 vote-round quorum scan 0x36879a0, dispatcher case 0.

The threshold dispatchers 0x54cae80 / 0x54ca6b0 / 0x2beecd0 call, for selector 0,
`0x36879a0(out, S + 0xbb8 | 0x1728, S + 0x3f08 | 0x4a78, &(S + 0xdb8 | 0x1928))`
(RE-009-i3923-hash-signature-threshold-dispatch-115). This script runs 0x36879a0 in the shared
offline interpreter tools/x86_115.py from the target bytes with every callee executed from the
target bytes, except what the recheck packet RE-009-i3923-hash-signature-recheck-115 already
serves from Python (allocator, memcmp/memcpy, panic slots and the shared stake check 0x36c7f70
with RE-008's `2*total < 3*S`). Its fixtures and helpers are imported from that packet's
verify.py, pinned by SHA-256. The result vector is compared with a Python model and written to
vectors.tsv for the Rust replay. The binary is never run. Standard library only.

    python3 -B research/work-items/RE-009-i3923-vote-round-quorum-scan-115/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

RECHECK = ROOT / "research/work-items/RE-009-i3923-hash-signature-recheck-115/verify.py"
RECHECK_SHA256 = "e06c047b6d5878a33568878b71f85405f31629d9bdfe2a699babfdf15ae78f93"


def load_recheck():
    data = RECHECK.read_bytes()
    if hashlib.sha256(data).hexdigest() != RECHECK_SHA256:
        raise SystemExit("recheck packet verify.py digest changed: %s" % hashlib.sha256(data).hexdigest())
    spec = importlib.util.spec_from_file_location("recheck115", RECHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rv = load_recheck()

SCAN = 0x36879A0
CALLERS = (0x54CAE80, 0x54CA6B0, 0x2BEECD0)
MAP_NONE = rv.MAP_NONE
STAKE_KEY = 0xE90C
ELEM = 0xA0

# B-tree node layouts: (leaf size, internal size, parent, parent_idx u16, len u16, edges).
# Outer rounds: keys 0x40 at +0 stride 0x40, values 0x48 at +0x2c8 stride 0x48 (read by 0x4506100).
OUTER = dict(leaf=0x5E8, internal=0x648, parent=0x2C0, idx=0x5E0, len=0x5E2, edges=0x5E8)
# Candidates: L1Map<[u8; 32], 0x40 candidate>, as in the recheck packet (values +0, keys +0x2c0).
CANDS = dict(leaf=0x430, internal=0x490, parent=0x420, idx=0x428, len=0x42A, edges=0x430)
# BTreeMap<[u8; 32], ()>: keys +0 stride 0x20 (the recheck packet's read_set32 layout).
SET32 = dict(leaf=0x170, internal=0x1D0, parent=0x160, idx=0x168, len=0x16A, edges=0x170)
# BTreeMap<[u8; 20], ()>: keys +8 stride 0x14 (the recheck packet's write_vset layout).
SET20 = dict(leaf=0xE8, internal=0x148, parent=0x0, idx=0xE4, len=0xE6, edges=0xE8)


def key64(n):
    """A 0x40-byte round key; the first byte orders keys by n."""
    return bytes([0x20 + n]) + bytes((n * 19 + j * 7 + 1) & 0xFF for j in range(63))


KEY64_ID = {key64(n): n for n in range(64)}


def f2b(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def fkey(v):
    return "%r/%016x" % (v, f2b(v))


# ------------------------------------------------------------------ fixtures

def build_btree(heap, items, lay, put):
    """One leaf up to 11 items, else a root over leaves of 6 (the recheck packet's shape).
    `put(node, slot, item)` writes key/value slot i. Returns (root, height)."""
    m = heap.m

    def node(chunk, internal):
        at = heap.take(lay["internal"] if internal else lay["leaf"], False)
        for i in range(lay["internal"] if internal else lay["leaf"]):
            m.memory.write(at + i, 1, 0xD5)
        m.memory.write(at + lay["parent"], 8, 0)
        m.memory.write(at + lay["len"], 2, len(chunk))
        for i, it in enumerate(chunk):
            put(at, i, it)
        return at
    if len(items) <= 11:
        return node(items, False), 0
    leaves, seps, i = [], [], 0
    while i < len(items):
        leaves.append(items[i:i + 6])
        i += 6
        if i < len(items):
            seps.append(items[i])
            i += 1
    if len(seps) == len(leaves):
        seps, extra = seps[:-1], seps[-1]
        leaves[-1] = leaves[-1] + [extra]
    root = node(seps, True)
    for j, chunk in enumerate(leaves):
        leaf = node(chunk, False)
        m.memory.write(leaf + lay["parent"], 8, root)
        m.memory.write(leaf + lay["idx"], 2, j)
        m.memory.write(root + lay["edges"] + 8 * j, 8, leaf)
    return root, 1


def write_set(heap, at, ids, form, kind, wrap=0, spare=0):
    m = heap.m
    keyf, size, lay, koff = ((rv.key32, 0x20, SET32, 0) if kind == 32 else (rv.addr20, 0x14, SET20, 8))
    keys = [keyf(n) for n in sorted(set(ids))]
    if form == "btree":
        if not keys:
            rv.write_words(m, at, (MAP_NONE, 0, 0, 0))
            return
        root, height = build_btree(heap, keys, lay, lambda node, i, k: m.memory.put_bytes(node + koff + size * i, k))
        rv.write_words(m, at, (MAP_NONE, root, height, len(keys)))
        return
    rv.write_words(m, at, rv.write_flat(heap, keys, size, lambda a, k: m.memory.put_bytes(a, k), wrap, spare))


def write_candidate(heap, at, c):
    write_set(heap, at, c["k32"], c["f32"], 32, c.get("wrap", 0), c.get("spare", 0))
    write_set(heap, at + 0x20, c["a20"], c["f20"], 20, c.get("wrap", 0), c.get("spare", 0))


def write_round_value(heap, at, r):
    m = heap.m
    heap.values[r["key"]] = at
    m.memory.write(at, 1, 1 if r["open"] else 0)
    for i in range(1, 0x28):
        m.memory.write(at + i, 1, (0x61 + 3 * i + r["key"]) & 0xFF)
    cands = sorted(r["cands"], key=lambda c: rv.digest(c["digest"]))
    if r["cform"] == "btree" and cands:
        root, height = build_btree(heap, cands, CANDS, lambda node, i, c: (
            m.memory.put_bytes(node + 0x2C0 + 0x20 * i, rv.digest(c["digest"])),
            write_candidate(heap, node + 0x40 * i, c)))
        rv.write_words(m, at + 0x28, (MAP_NONE, root, height, len(cands)))
        return

    def row(a, c):
        m.memory.put_bytes(a, rv.digest(c["digest"]))
        write_candidate(heap, a + 0x20, c)
    rv.write_words(m, at + 0x28, rv.write_flat(heap, cands, 0x60, row, r.get("wrap", 0), r.get("spare", 0)))


def write_rounds(heap, at, case):
    m = heap.m
    rounds = sorted(case["rounds"], key=lambda r: r["key"])
    if case["form"] == "btree":
        if not rounds:
            rv.write_words(m, at, (MAP_NONE, 0, 0, 0))
            return
        root, height = build_btree(heap, rounds, OUTER, lambda node, i, r: (
            m.memory.put_bytes(node + 0x40 * i, key64(r["key"])),
            write_round_value(heap, node + 0x2C8 + 0x48 * i, r)))
        rv.write_words(m, at, (MAP_NONE, root, height, len(rounds)))
        return

    def row(a, r):
        m.memory.put_bytes(a, key64(r["key"]))
        write_round_value(heap, a + 0x40, r)
    rv.write_words(m, at, rv.write_flat(heap, rounds, 0x88, row, case.get("wrap", 0), case.get("spare", 0)))


# ------------------------------------------------------------------ reading the result

def read_set(m, words, kind):
    """Returns (form, ids in stored order, storage blocks)."""
    ids_of, size, lay, koff = ((rv.KEY32_ID, 0x20, SET32, 0) if kind == 32 else (rv.ADDR_ID, 0x14, SET20, 8))
    cap, ptr, head, length = words
    if cap != MAP_NONE:
        ids = [ids_of.get(m.memory.bytes_at(ptr + ((head + i) % cap) * size, size), -1) for i in range(length)]
        return "flat", ids, ({ptr} if cap else set())
    ids, storage = [], set()

    def walk(node, level):
        storage.add(node)
        n = m.memory.read(node + lay["len"], 2)
        for i in range(n + 1):
            if level:
                walk(m.memory.read(node + lay["edges"] + 8 * i, 8), level - 1)
            if i < n:
                ids.append(ids_of.get(m.memory.bytes_at(node + koff + size * i, size), -1))
    if ptr:
        walk(ptr, head)
    if len(ids) != length:
        raise x.Halt("set length word %d != %d keys" % (length, len(ids)))
    return "btree", ids, storage


def run_scan(case, machine, real, slots_real):
    m = machine
    m.memory.reset()
    m.memory.statics.clear()
    heap = rv.Heap(m)
    heap.case = case
    m.slots = {}
    m.memory.statics.update(slots_real)
    for i, (slot, role) in enumerate(rv.GOT.items()):
        m.memory.statics[slot] = rv.FAKE + 0x10 * i
        m.slots[rv.FAKE + 0x10 * i] = getattr(heap, role)
    m.memory.statics[rv.ONCE_STATE] = 0
    m.real = real
    m.calls = {rv.STAKE: heap.stake}
    heap.tag = "fixed"
    heap.values = {}
    obj = heap.take(0x48, False)
    for i in range(0x48):
        m.memory.write(obj + i, 1, 0x90 ^ i)
    write_rounds(heap, obj + 0x18, case)
    m.memory.write(obj + 0x38, 8, f2b(case["fraction"]))
    stake = heap.take(0x60, False)
    for i in range(0x60):
        m.memory.write(stake + i, 1, 0x4B ^ i)
    m.memory.write(stake + 0x58, 8, STAKE_KEY)
    ref = rv.write_vset(heap, case["vset"])
    setup_end = heap.setup_next
    out = heap.take(0x18, False)        # the result slot is the only setup block the scan writes
    before = m.memory.bytes_at(rv.SETUP_BASE, setup_end - rv.SETUP_BASE)
    m.steps = 0
    try:
        m.run(SCAN, {x.RDI: out, x.RSI: obj, x.RDX: stake, x.RCX: ref})
    except (x.Halt, x.EvidenceError, x.Panicked) as err:
        return {"halt": str(err)}
    except (KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
        # Only mutated bodies reach this (fixtures out of range); a real run never does.
        return {"halt": "%s: %s" % (type(err).__name__, err)}
    after = m.memory.bytes_at(rv.SETUP_BASE, setup_end - rv.SETUP_BASE)
    # The scan writes back into the round values (+0 word, +8 digest); everything else it borrows.
    windows = {k: (a - rv.SETUP_BASE, a - rv.SETUP_BASE + 0x28) for k, a in heap.values.items()}
    outside = [i for i in range(len(before)) if before[i] != after[i]
               and not any(lo <= i < hi for lo, hi in windows.values())]
    rounds_after = []
    for k, (lo, hi) in sorted(windows.items()):
        if before[lo:hi] != after[lo:hi]:
            rounds_after.append((k, struct.unpack_from("<Q", after, lo)[0],
                                 rv.DIGEST_ID.get(after[lo + 8:hi], -1)))
    cap, ptr, n = (m.memory.read(out + 8 * i, 8) for i in range(3))
    decisions, storage = [], ({ptr} if cap else set())
    try:
        for i in range(n):
            e = ptr + ELEM * i
            f32, k32, s32 = read_set(m, tuple(m.memory.read(e + 0x40 + 8 * j, 8) for j in range(4)), 32)
            f20, a20, s20 = read_set(m, tuple(m.memory.read(e + 0x60 + 8 * j, 8) for j in range(4)), 20)
            storage |= s32 | s20
            decisions.append((KEY64_ID.get(m.memory.bytes_at(e, 0x40), -1),
                              rv.DIGEST_ID.get(m.memory.bytes_at(e + 0x80, 0x20), -1),
                              f32, tuple(k32), f20, tuple(a20)))
    except x.Halt as err:
        return {"halt": str(err)}
    code_live = {p for p in heap.live if p >= rv.CODE_BASE}
    return {
        "decisions": decisions,
        "rounds_written": rounds_after,
        "stake_calls": heap.stake_calls,
        "inputs_unchanged_outside_round_values": not outside,
        "borrowed_inputs_live": all(p in heap.live for p, tag in heap.owner.items() if tag == "fixed"),
        "code_live_is_result": code_live == storage,
        "dealloc_errors": heap.errors,
        "steps": m.steps,
    }


# ------------------------------------------------------------------ reconstruction

def model(case, variant=None):
    frac = case["fraction"]
    vset = set(case["vset"])
    weights = case["weights"]
    out, calls = [], []
    for r in sorted(case["rounds"], key=lambda r: r["key"]):
        if not r["open"] and variant != "closed_rounds_scanned":
            continue
        picked = []
        for c in sorted(r["cands"], key=lambda c: rv.digest(c["digest"])):
            ids32 = tuple(sorted(set(c["k32"])))
            ids20 = tuple(sorted(set(c["a20"])))
            calls.append((STAKE_KEY, ids32))
            if not 2 * case["total"] < 3 * sum(weights.get(i, 0) for i in ids32):
                continue
            count = len(set(ids20) & vset) if variant != "count_all_voters" else len(ids20)
            total = len(vset) if variant != "total_from_voters" else len(ids20)
            if frac == 0.0 and variant != "zero_not_bypassed":
                ok = True
            elif variant == "count_ge":
                ok = float(count) >= frac * float(total)
            else:
                ok = float(count) > frac * float(total)
            if ok:
                picked.append((r["key"], c["digest"], c["f32"], ids32, c["f20"], ids20))
                if variant not in ("all_supported", "last_supported"):
                    break
        if variant == "last_supported" and picked:
            picked = picked[-1:]
        out.extend(picked)
    written = [(d[0], 0, d[1]) for d in out] if variant != "rounds_not_marked" else []
    return {"decisions": out, "stake_calls": calls, "rounds_written": written}


VARIANTS = ("rounds_not_marked", "closed_rounds_scanned", "count_all_voters", "total_from_voters", "zero_not_bypassed", "count_ge",
            "all_supported", "last_supported")


def check(case, res, variant=None):
    if "halt" in res:
        return False
    want = model(case, variant)
    got = [tuple(tuple(v) if isinstance(v, list) else v for v in d) for d in res["decisions"]]
    calls = [(k, tuple(ids)) for k, ids in res["stake_calls"]]
    written = [tuple(w) for w in res["rounds_written"]]
    return (got == want["decisions"] and calls == want["stake_calls"] and written == want["rounds_written"]
            and res["inputs_unchanged_outside_round_values"]
            and res["borrowed_inputs_live"] and res["code_live_is_result"] and not res["dealloc_errors"])


# ------------------------------------------------------------------ cases

FRACTIONS = (0.0, -0.0, 0.5, 2.0 / 3.0, 1.0 / 3.0, 1.0, 0.25, float("nan"), float("inf"), float("-inf"), -0.5, 5e-324)


def cand(d, k32, a20, f32="flat", f20="flat", wrap=0, spare=0):
    return {"digest": d, "k32": k32, "a20": a20, "f32": f32, "f20": f20, "wrap": wrap, "spare": spare}


def cases():
    rng = random.Random(39230)
    out = []
    base = {"form": "flat", "vset": [1, 2, 3, 4], "weights": {1: 1, 2: 1, 3: 1}, "total": 3}
    # Count gate edges: one open round, signers {1,2,3} pass the stake check; vset of 4.
    for frac in FRACTIONS:
        for overlap in range(5):
            for extra in (0, 3):
                a20 = list(range(1, 1 + overlap)) + [20 + k for k in range(extra)]
                out.append(dict(base, fraction=frac, rounds=[
                    {"key": 5, "open": True, "cform": "flat", "cands": [cand(11, [1, 2, 3], a20),
                                                                        cand(12, [1, 2, 3], [1, 2, 3, 4])]}]))
    # Empty validator set: count 0 against fraction * 0.
    for frac in FRACTIONS:
        out.append(dict(base, fraction=frac, vset=[], rounds=[
            {"key": 1, "open": True, "cform": "flat", "cands": [cand(3, [1, 2, 3], [1])]}]))
    # Stake edges (exactly two thirds fails), closed rounds, first supported candidate wins.
    for form in ("flat", "btree"):
        for weights in ({1: 1, 2: 1, 3: 1}, {1: 2, 2: 1}, {1: 0, 2: 0}, {}):
            total = sum(weights.values())
            out.append(dict(base, form=form, fraction=0.5, weights=weights, total=total, rounds=[
                {"key": 2, "open": True, "cform": "flat", "cands": [cand(1, [1], [1, 2, 3]), cand(2, [1, 2], [1, 2, 3]),
                                                                    cand(4, [1, 2, 3], [1, 2, 3])]},
                {"key": 3, "open": False, "cform": "flat", "cands": [cand(5, [1, 2, 3], [1, 2, 3, 4])]},
                {"key": 4, "open": True, "cform": "btree", "cands": [cand(6, [2, 3], [1, 2, 3], "btree", "btree"),
                                                                     cand(7, [1, 2, 3], [4], "btree", "flat")]},
                {"key": 6, "open": True, "cform": "flat", "cands": []}]))
    # Generated grid.
    for n in range(320):
        big = n % 5 == 2
        nr = rng.choice((0, 1, 2, 3, 4, 6) + ((12, 14) if n % 7 == 3 else ()))
        keys = sorted(rng.sample(range(40), nr))
        rounds, did = [], 0
        for k in keys:
            cs = []
            for _ in range(rng.choice((0, 1, 1, 2, 3, 4))):
                did += 1
                cs.append(cand((did * 37 + n) % 250, rng.sample(range(8), rng.choice((0, 1, 2, 4, 5, 6, 8))),
                               rng.sample(range(24), rng.choice((0, 1, 2, 3, 5, 12, 16) if big else (0, 1, 2, 3, 4))),
                               rng.choice(("flat", "flat", "btree")), rng.choice(("flat", "flat", "btree")),
                               rng.randint(0, 2), rng.randint(0, 1)))
            uniq = {}
            for c in cs:
                uniq.setdefault(c["digest"], c)
            rounds.append({"key": k, "open": rng.random() < 0.8, "cands": list(uniq.values()),
                           "cform": rng.choice(("flat", "flat", "btree")), "wrap": rng.randint(0, 2),
                           "spare": rng.randint(0, 1)})
        weights = {k: rng.randint(0, 5) for k in range(8)}
        out.append({
            "form": "btree" if n % 4 == 3 else "flat", "wrap": n % 3, "spare": n % 2,
            "fraction": FRACTIONS[n % len(FRACTIONS)],
            "vset": rng.sample(range(24), rng.choice((0, 2, 5, 12, 20) if big else (0, 1, 3, 6))),
            "weights": weights, "total": sum(weights.values()), "rounds": rounds,
        })
    return out


def encode_case(n, case, res):
    """vectors.tsv row: inputs and the executed #115 result (not the model's)."""
    def ids(v):
        return ",".join(str(i) for i in v)
    rounds = "|".join("%d:%d:%s" % (r["key"], int(r["open"]), ";".join(
        "%d/%s/%s" % (c["digest"], ids(sorted(set(c["k32"]))), ids(sorted(set(c["a20"]))))
        for c in r["cands"])) for r in sorted(case["rounds"], key=lambda r: r["key"]))
    got = "|".join("%d:%d:%s:%s" % (d[0], d[1], ids(d[3]), ids(d[5])) for d in res["decisions"])
    return "\t".join((str(n), "%016x" % f2b(case["fraction"]), ids(sorted(case["vset"])),
                      ",".join("%d:%d" % kv for kv in sorted(case["weights"].items())), rounds or "-", got or "-"))


# ------------------------------------------------------------------ static facts

def call_sites(image, caller):
    """Each direct call of 0x36879a0 in `caller` with the lea displacements that set rsi/rdx/rcx."""
    s, e = image.exact_fde(caller)
    rows = x.decode_range(image, s, e)
    out = []
    for i, r in enumerate(rows):
        if r.op == "call" and r.target == SCAN:
            prev = rows[max(0, i - 8):i]
            out.append({"site": "%#x" % r.va, "before": [p.data.hex() for p in prev]})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    real = frozenset(image.starts) - {rv.STAKE}
    slots_real = rv.real_slots(image)
    grid = cases()
    m = x.Machine(image)
    lines, vectors, results = [], [], []
    mismatches = halts = 0
    totals = {"rounds": 0, "open_rounds": 0, "candidates": 0, "stake_calls": 0, "decisions": 0,
              "btree_clones": 0, "zero_fraction_decisions": 0}
    for n, case in enumerate(grid):
        res = run_scan(case, m, real, slots_real)
        results.append(res)
        ok = check(case, res)
        mismatches += not ok
        halts += "halt" in res
        totals["rounds"] += len(case["rounds"])
        totals["open_rounds"] += sum(1 for r in case["rounds"] if r["open"])
        totals["candidates"] += sum(len(r["cands"]) for r in case["rounds"])
        if "halt" not in res:
            totals["stake_calls"] += len(res["stake_calls"])
            totals["decisions"] += len(res["decisions"])
            totals["btree_clones"] += sum((d[2] == "btree") + (d[4] == "btree") for d in res["decisions"])
            totals["zero_fraction_decisions"] += len(res["decisions"]) if case["fraction"] == 0.0 else 0
            vectors.append(encode_case(n, case, res))
        lines.append("\t".join(str(v) for v in (
            n, case["form"], len(case["rounds"]), fkey(case["fraction"]), len(case["vset"]),
            ",".join("%d:%d" % (d[0], d[1]) for d in res.get("decisions", [])) or "-",
            "halt" if "halt" in res else res["steps"], int(ok))))
    seen = set(m.seen)
    negatives = {v: sum(1 for case, r in zip(grid, results) if not check(case, r, v)) for v in VARIANTS}
    # Mutation: flip each conditional jump of 0x36879a0 on a sample of cases.
    sample = [i for i in range(len(grid)) if i % 11 == 0 or (i < 140 and i % 4 == 1)]
    mutants = []
    for va, at, opcode in rv.jcc_sites(image, SCAN):
        mm = x.Machine(image, {at: opcode ^ 1})
        killed = sum(1 for i in sample if not check(grid[i], run_scan(grid[i], mm, real, slots_real)))
        mutants.append({"va": "%#x" % va, "reached": va in seen, "killed_cases": killed})
    s, e = image.exact_fde(SCAN)
    summary = {
        "target_sha256": x.SHA256,
        "recheck_packet_verify_sha256": RECHECK_SHA256,
        "scan": {"fde": ["%#x" % s, "%#x" % e], "bytes": e - s,
                 "instructions": len(x.decode_range(image, s, e)),
                 "instructions_reached": len([v for v in seen if s <= v < e]),
                 "direct_calls": rv.direct_calls(image, SCAN),
                 "sha256": hashlib.sha256(bytes(image.blob[image.offset(s):image.offset(s) + e - s])).hexdigest()},
        "callers": {"%#x" % c: call_sites(image, c) for c in CALLERS},
        "cases": len(grid),
        "mismatches_vs_model": mismatches,
        "halts": halts,
        "totals": totals,
        "negative_controls_caught_cases": negatives,
        "mutation_sample_cases": len(sample),
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed_cases"]),
                    "survived_reached": [r["va"] for r in mutants if r["reached"] and not r["killed_cases"]],
                    "unreached": [r["va"] for r in mutants if not r["reached"]]},
    }
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "cases.tsv": "case\tform\trounds\tfraction\tvset\tdecisions\tsteps\tmodel_ok\n" + "\n".join(lines) + "\n",
        "vectors.tsv": "case\tfraction_bits\tvset\tweights\trounds(key:open:digest/k32/a20;...|...)\tdecisions(key:digest:k32:a20|...)\n"
                       + "\n".join(vectors) + "\n",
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
    print(json.dumps({k: summary[k] for k in ("scan", "cases", "mismatches_vs_model", "halts", "totals",
                                               "negative_controls_caught_cases", "mutants")}, indent=1, sort_keys=True))
    if mismatches or halts or not all(negatives.values()) or summary["mutants"]["survived_reached"]:
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
