#!/usr/bin/env python3
"""RE-009 #3923: execute the two vote insert bodies 0x28aeac0 / 0x28b2f10 of node #115.

`(out, tracker, height, &digest, &pair, &signature, stake, &&vset)`. The pair holds an optional
32-byte key at +0 and an optional 20-byte address at +0x21. For each present signer, key first,
the body tests membership, admission and the 2,200 open-vote bound, stores the 72-byte signature
and, when the candidate becomes supported, marks the height as selected and returns a clone.

Both bodies run in the shared offline interpreter tools/x86_115.py with every callee executed
from the target bytes, except the shared stake check 0x36c7f70 (Python, RE-008's published
`2*total < 3*S`), the 32-byte key test 0x37141b0 (Python, a per-case set) and the allocator,
memcmp and memcpy slots. The binary is never run. Standard library only.

    python3 -B research/work-items/RE-009-i3923-vote-insert-emulation-115/verify.py [--write]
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
RECHECK = ROOT / "research/work-items/RE-009-i3923-hash-signature-recheck-115/verify.py"
RECHECK_SHA256 = "e06c047b6d5878a33568878b71f85405f31629d9bdfe2a699babfdf15ae78f93"
if hashlib.sha256(RECHECK.read_bytes()).hexdigest() != RECHECK_SHA256:
    raise SystemExit("the merged recheck fixtures changed")
spec = importlib.util.spec_from_file_location("recheck_115", RECHECK)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
x = base.x

BODIES = (0x28AEAC0, 0x28B2F10)
SUPPORT = 0x28A9DB0
MEMBER = 0x37141B0
MEMBER_SLOT = 0x64E6AC0
LIMIT = 2_200
COLLECT = {0x28AEAC0: 0x2366E20, 0x28B2F10: 0x2376960}
HEAD_ROWS = 10
DISCARDED = range(0x28AFB2A, 0x28AFC12)      # a candidate lookup whose result is not used
MAP_NONE = base.MAP_NONE
OUT_NONE = MAP_NONE + 1
STEPS = 3_000_000

# B-tree nodes: key offset / size, value offset / size, parent, parent index, length, edges.
# Leaf size = edges; an internal node adds twelve edges.
HEIGHTS = dict(k=8, ks=8, v=0x60, vs=0x48, up=0, ix=0x378, n=0x37A, e=0x380)
CANDS = dict(k=0x2C0, ks=32, v=0, vs=0x40, up=0x420, ix=0x428, n=0x42A, e=0x430)
LONG = dict(k=0, ks=32, v=0x168, vs=0x48, up=0x160, ix=0x480, n=0x482, e=0x488)
SHORT = dict(k=0x320, ks=20, v=8, vs=0x48, up=0, ix=0x3FC, n=0x3FE, e=0x400)
# Flat rows: stride, key size, value offset, value size.
FLAT = {id(HEIGHTS): (0x50, 8, 8, 0x48), id(CANDS): (0x60, 32, 0x20, 0x40),
        id(LONG): (0x68, 32, 0x20, 0x48), id(SHORT): (0x60, 20, 0x18, 0x48)}


def signature(tag):
    """72 bytes: distinct per tag, including the seven bytes after the 65-byte signature."""
    return hashlib.sha256(b"a%d" % tag).digest() + hashlib.sha256(b"b%d" % tag).digest() + struct.pack("<Q", tag)


# ------------------------------------------------------------------ fixtures

def write_map(heap, at, rows, node, form, put_value, wrap=0, spare=0):
    """rows = [(key bytes, value)] in key order; put_value(address, value)."""
    m = heap.m
    if form == "flat":
        stride, ks, vo, _ = FLAT[id(node)]

        def row(row_at, r):
            m.memory.put_bytes(row_at, r[0])
            put_value(row_at + vo, r[1])
        base.write_words(m, at, base.write_flat(heap, rows, stride, row, wrap, spare))
        return

    def new(chunk, children):
        here = heap.take(node["e"] + (0x60 if children else 0), False)
        m.memory.write(here + node["up"], 8, 0)
        m.memory.write(here + node["n"], 2, len(chunk))
        for i, (k, v) in enumerate(chunk):
            m.memory.put_bytes(here + node["k"] + node["ks"] * i, k)
            put_value(here + node["v"] + node["vs"] * i, v)
        for i, child in enumerate(children):
            m.memory.write(here + node["e"] + 8 * i, 8, child)
            m.memory.write(child + node["up"], 8, here)
            m.memory.write(child + node["ix"], 2, i)
        return here
    if not rows:
        base.write_words(m, at, (MAP_NONE, 0, 0, 0))
        return
    level, items, children = 0, list(rows), []
    while len(items) > 11:
        groups, seps, i = [], [], 0
        while i < len(items):
            size = 6 if len(items) - i >= 12 or len(items) - i <= 6 else len(items) - i - 6
            size = min(size, 11)
            groups.append(items[i:i + size])
            i += size
            if i < len(items):
                seps.append(items[i])
                i += 1
        if len(seps) == len(groups):          # a trailing separator goes back into its left group
            groups[-1] = groups[-1] + [seps.pop()]
        made, c = [], 0
        for g in groups:
            made.append(new(g, children[c:c + len(g) + 1] if children else []))
            c += len(g) + 1
        items, children, level = seps, made, level + 1
    base.write_words(m, at, (MAP_NONE, new(items, children), level, len(rows)))


def write_tracker(heap, at, case):
    m = heap.m

    def put_sig(a, tag):
        m.memory.put_bytes(a, signature(tag))

    def put_cand(a, c):
        write_map(heap, a, [(base.key32(k), t) for k, t in sorted(c["long"].items())], LONG,
                  c.get("lform", "flat"), put_sig, c.get("wrap", 0), c.get("spare", 0))
        write_map(heap, a + 0x20, [(base.addr20(k), t) for k, t in sorted(c["short"].items())], SHORT,
                  c.get("sform", "flat"), put_sig, c.get("wrap", 0), c.get("spare", 0))

    def put_height(a, e):
        rows = [(base.digest(d), e["cands"][d]) for d in sorted(e["cands"], key=base.digest)]
        write_map(heap, a, rows, CANDS, e.get("form", "flat"), put_cand, e.get("wrap", 0), e.get("spare", 0))
        m.memory.write(a + 0x20, 1, 0 if e["sel"] is not None else 1)
        m.memory.put_bytes(a + 0x21, base.digest(e["sel"] if e["sel"] is not None else base.UNSET_DIGEST))
        m.memory.put_bytes(a + 0x41, bytes([0x77] * 7))
    rows = [(struct.pack("<Q", h), e) for h, e in sorted(case["heights"].items())]
    write_map(heap, at, rows, HEIGHTS, case.get("form", "flat"), put_height, case.get("wrap", 0), case.get("spare", 0))


# ------------------------------------------------------------------ reading results

def read_map(m, at, node, get_value, storage):
    cap, ptr, head, length = (m.memory.read(at + 8 * i, 8) for i in range(4))
    rows = []
    if cap != MAP_NONE:
        stride, ks, vo, _ = FLAT[id(node)]
        if cap:
            storage.add(ptr)
        if length > cap:
            raise x.Halt("deque length above its capacity")
        for i in range(length):
            row = ptr + ((head + i) % cap) * stride
            rows.append((m.memory.bytes_at(row, ks), get_value(row + vo)))
        return "flat", rows

    def walk(here, level):
        storage.add(here)
        n = m.memory.read(here + node["n"], 2)
        if n > 11 or level > 8:
            raise x.Halt("bad b-tree node")
        for i in range(n + 1):
            if level:
                walk(m.memory.read(here + node["e"] + 8 * i, 8), level - 1)
            if i < n:
                rows.append((m.memory.bytes_at(here + node["k"] + node["ks"] * i, node["ks"]),
                             get_value(here + node["v"] + node["vs"] * i)))
    if ptr:
        walk(ptr, head)
    if len(rows) != length:
        raise x.Halt("b-tree length word %d != %d rows" % (length, len(rows)))
    return "btree", rows


def named(rows, ids):
    keys = [k for k, _ in rows]
    if keys != sorted(set(keys)):
        raise x.Halt("rows out of key order")
    return {ids.get(k, k.hex()): v for k, v in rows}


def read_signers(m, at, storage):
    def sig(a):
        raw = m.memory.bytes_at(a, 0x48)
        tag = struct.unpack_from("<Q", raw, 64)[0]
        return tag if tag < 1 << 32 and signature(tag) == raw else raw.hex()
    lform, long = read_map(m, at, LONG, sig, storage)
    sform, short = read_map(m, at + 0x20, SHORT, sig, storage)
    return {"long": named(long, base.KEY32_ID), "short": named(short, base.ADDR_ID), "forms": (lform, sform)}


def read_tracker(m, at, storage):
    def height(a):
        form, rows = read_map(m, a, CANDS, lambda c: read_signers(m, c, storage), storage)
        tag = m.memory.read(a + 0x20, 1)
        sel = None if tag == 1 else base.DIGEST_ID.get(m.memory.bytes_at(a + 0x21, 32), -1)
        return {"sel": sel, "cands": named(rows, base.DIGEST_ID), "form": form}
    form, rows = read_map(m, at, HEIGHTS, height, storage)
    keys = [int.from_bytes(k, "little") for k, _ in rows]
    if keys != sorted(set(keys)):
        raise x.Halt("heights out of order")
    return form, dict(zip(keys, (v for _, v in rows)))


# ------------------------------------------------------------------ running a body

def run_body(image, entry, case, m, real, slots_real):
    m.memory.reset()
    m.memory.statics.clear()
    heap = base.Heap(m)
    heap.case = case
    m.slots = {}
    m.memory.statics.update(slots_real)
    for i, (slot, role) in enumerate(base.GOT.items()):
        m.memory.statics[slot] = base.FAKE + 0x10 * i
        m.slots[base.FAKE + 0x10 * i] = getattr(heap, role)
    member_calls, freed = [], []
    dealloc_slot = next(k for k, v in m.slots.items() if v == heap.dealloc)

    def dealloc(mm):
        if mm.regs[x.RSI] == 8 * HEAD_ROWS and COLLECT[entry] in mm.seen:
            words = struct.unpack("<10Q", mm.memory.bytes_at(mm.regs[x.RDI], 8 * HEAD_ROWS))
            freed.append(tuple(mm.memory.read(p, 8) for p in words))         # references to the height keys
        heap.dealloc(mm)
    m.slots[dealloc_slot] = dealloc
    m.seen = set()

    def member(mm):
        key = base.KEY32_ID.get(mm.memory.bytes_at(mm.regs[x.RSI], 32), -1)
        member_calls.append((mm.regs[x.RDI] == stake, key))
        mm.regs[x.RAX] = int(key in case["active"])
    m.real = real
    m.calls = {base.STAKE: heap.stake}
    m.memory.statics[MEMBER_SLOT] = base.FAKE + 0x1000
    m.slots[base.FAKE + 0x1000] = member
    m.step_limit = STEPS
    tracker = heap.take(0xB8, False)
    for i in range(0xB8):
        m.memory.write(tracker + i, 1, 0xC0 ^ i)
    m.memory.write(tracker + 0x38, 8, struct.unpack("<Q", struct.pack("<d", case["fraction"]))[0])
    heap.tag = "storage"
    write_tracker(heap, tracker + 0x18, case)
    heap.tag = "fixed"
    before = m.memory.bytes_at(tracker, 0xB8)
    stake = heap.take(0x60, False)
    m.memory.write(stake + 0x58, 8, 0xE90C)
    ref = base.write_vset(heap, case["vset"])
    claim = heap.take(32, False)
    m.memory.put_bytes(claim, base.digest(case["digest"]))
    pair = heap.take(54, False)
    m.memory.put_bytes(pair, (b"\1" + base.key32(case["key"]) if case["key"] is not None else b"\0" + b"\xee" * 32)
                       + (b"\1" + base.addr20(case["addr"]) if case["addr"] is not None else b"\0" + b"\xdd" * 20))
    sig = heap.take(0x48, False)
    m.memory.put_bytes(sig, signature(case["sig"]))
    inputs = [(a, m.memory.bytes_at(a, n)) for a, n in ((claim, 32), (pair, 54), (sig, 0x48), (stake, 0x60))]
    out = heap.take(0x60, False)
    m.steps = 0
    try:
        m.run(entry, {x.RDI: out, x.RSI: tracker, x.RDX: case["height"], x.RCX: claim, x.R8: pair, x.R9: sig},
              stack=(stake, ref))
        storage = set()
        form, heights = read_tracker(m, tracker + 0x18, storage)
        result = None
        if m.memory.read(out, 8) != OUT_NONE:
            result = read_signers(m, out, storage)
            result["digest"] = base.DIGEST_ID.get(m.memory.bytes_at(out + 0x40, 32), -1)
    except (x.Halt, x.EvidenceError, x.Panicked) as err:
        return {"halt": str(err)}
    except (KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
        return {"halt": "%s: %s" % (type(err).__name__, err)}      # mutated bodies only
    after = m.memory.bytes_at(tracker, 0xB8)
    fixed = {p for p, tag in heap.owner.items() if tag == "fixed"}
    return {
        "form": form, "heights": heights, "result": result,
        "stake_calls": heap.stake_calls, "member_calls": member_calls,
        "other_bytes_unchanged": before[:0x18] == after[:0x18] and before[0x38:] == after[0x38:],
        "inputs_unchanged": all(m.memory.bytes_at(a, len(b)) == b for a, b in inputs),
        "live_is_reachable": set(heap.live) - fixed == storage and fixed <= set(heap.live),
        "collected": freed, "dealloc_errors": heap.errors, "steps": m.steps,
    }


# ------------------------------------------------------------------ reconstruction

def copy_heights(case):
    return {h: {"sel": e["sel"], "cands": {d: {"long": dict(c["long"]), "short": dict(c["short"])}
                                           for d, c in e["cands"].items()}} for h, e in case["heights"].items()}


def model(case, variant=None):
    heights, h, d = copy_heights(case), case["height"], case["digest"]
    vset, fraction = set(case["vset"]), case["fraction"]
    stake_calls, member_calls, result = [], [], None

    def supported(c):
        ids = tuple(sorted(c["long"]))
        stake_calls.append((0xE90C, ids))
        if not 2 * case["total"] < 3 * sum(case["weights"].get(i, 0) for i in ids):
            return False
        if fraction == 0.0:
            return True
        return float(len(set(c["short"]) & vset)) > float(len(vset)) * fraction
    signers = [("long", case["key"]), ("short", case["addr"])]
    if variant == "address_first":
        signers.reverse()
    for family, who in signers:
        if who is None:
            continue
        if family == "long":
            member_calls.append((True, who))
            if who not in case["active"]:
                continue
        elif who not in vset and variant != "address_unchecked":
            continue
        entry = heights.get(h)
        if entry and entry["sel"] is not None and entry["sel"] != d and variant != "selected_conflict_admitted":
            continue
        if not (entry and d in entry["cands"] and variant != "existing_counted"):
            n = sum(1 for e in heights.values() for dd, c in e["cands"].items()
                    if (dd != e["sel"] or variant == "selected_counted")
                    and (who in c[family] or (variant == "families_merged" and who in c["short" if family == "long" else "long"])))
            if n > LIMIT - 1 + (variant == "limit_plus_one") - (variant == "limit_minus_one"):
                continue
        entry = heights.setdefault(h, {"sel": None, "cands": {}})
        cand = entry["cands"].setdefault(d, {"long": {}, "short": {}})
        was = entry["sel"] is not None or supported(cand)
        if variant == "keep_old_signature":
            cand[family].setdefault(who, case["sig"])
        else:
            cand[family][who] = case["sig"]
        if (not was or variant == "level_triggered") and supported(cand):
            entry["sel"] = d
            result = {"long": dict(cand["long"]), "short": dict(cand["short"]), "digest": d}
    collected = [tuple(sorted(heights)[:HEAD_ROWS])] if 2 * len(heights) > LIMIT - (variant == "collect_early") else []
    return {"heights": heights, "result": result, "stake_calls": stake_calls, "member_calls": member_calls,
            "collected": collected}


VARIANTS = ("address_first", "address_unchecked", "selected_conflict_admitted", "existing_counted", "selected_counted",
            "families_merged", "limit_plus_one", "limit_minus_one", "keep_old_signature", "level_triggered",
            "collect_early")


def plain(heights):
    return {h: {"sel": e["sel"], "cands": {d: {"long": c["long"], "short": c["short"]} for d, c in e["cands"].items()}}
            for h, e in heights.items()}


def check(case, got, variant=None):
    if "halt" in got:
        return False
    want = model(case, variant)
    result = got["result"] and {k: got["result"][k] for k in ("long", "short", "digest")}
    return (plain(got["heights"]) == want["heights"] and result == want["result"]
            and got["stake_calls"] == want["stake_calls"] and got["member_calls"] == want["member_calls"]
            and got["collected"] == want["collected"]
            and got["other_bytes_unchanged"] and got["inputs_unchanged"] and got["live_is_reachable"]
            and not got["dealloc_errors"])


# ------------------------------------------------------------------ cases

def cand(long=(), short=(), tag=1000, **kw):
    return dict({"long": {k: tag + k for k in long}, "short": {k: tag + 100 + k for k in short}}, **kw)


def filled(count, family, who, selected=0):
    """`count` open candidates holding `who`, 75 per height from height 1000, plus `selected`
    heights whose selected digest holds it too."""
    heights, left, h = {}, count, 1000
    while left:
        n = min(left, 75)
        heights[h] = {"sel": None, "cands": {d: cand(**{family: (who,)}) for d in range(n)}}
        left, h = left - n, h + 1
    for i in range(selected):
        heights[h + i] = {"sel": 3, "cands": {3: cand(**{family: (who,)})}}
    return heights


def mixed(rng, count, family, who):
    """`count` open candidates holding `who` among rows that do not, in every map form: tree and
    flat signer maps, tree and flat candidate maps, and selected heights whose selected digest
    also holds `who` (not counted) next to open ones (counted)."""
    heights, left, h, trees = {}, count, 1000, 0
    other = [k for k in range(64) if k != who]
    while left:
        cands, sel, size = {}, None, rng.choice((1, 7, 40, 75, 90))
        for d in rng.sample(range(200), size):
            near = rng.sample(other, rng.choice((0, 1)))
            form = "flat"
            if trees < 220 and rng.random() < 0.3:
                form, trees = "btree", trees + 1
                near = rng.sample(other, rng.choice((0, 3, 10) if trees % 11 else (25,)))
            holds = left > 0 and rng.random() < 0.9
            left -= holds
            cands[d] = cand(**{family: near + [who] * holds, "lform": form, "sform": form})
        if h % 3 == 0 and size < 90:
            sel = next(d for d in range(200) if d not in cands)
            cands[sel] = cand(**{family: (who,)})
        heights[h] = {"sel": sel, "cands": cands, "form": rng.choice(("flat", "btree")), "wrap": rng.randint(0, 3)}
        h += 1
    return heights


def cases():
    one = {1: 1, 2: 1, 3: 1}
    start = dict(fraction=0.5, vset=[1, 2, 3], active=[1, 2, 3], weights=one, total=3, height=7, digest=11, key=1, addr=1, sig=5)
    out = []

    def add(**kw):
        out.append(dict(start, **kw))
    # Signer presence and membership on an empty tracker.
    for key in (None, 1, 9):
        for addr in (None, 1, 9):
            for form in ("flat", "btree"):
                add(heights={}, key=key, addr=addr, form=form)
    # Crossing on the key, on the address, already supported on entry, repeated votes, conflicts.
    for sel in (None, 11, 12):
        for long in ((), (2,), (2, 3), (1, 2, 3)):
            for short in ((), (2,), (1, 2)):
                for key, addr in ((1, None), (None, 1), (1, 1)):
                    add(heights={7: {"sel": sel, "cands": {11: cand(long, short), 12: cand((2,), (3,))}}}, key=key, addr=addr)
    for fraction in base.FRACTIONS:
        for short in ((), (1,), (1, 2)):
            add(heights={7: {"sel": None, "cands": {11: cand((1, 2), short)}}}, key=3, addr=3, fraction=fraction)
    # The bound: open candidates of the same signer over all heights.
    for family, who in (("long", dict(key=1, addr=None)), ("short", dict(key=None, addr=1))):
        for count in (LIMIT - 1, LIMIT, LIMIT + 1):
            for selected in (0, 2):
                add(heights=filled(count, family, 1, selected), bound=(family, count, selected, "none"), **who)
        add(heights=filled(LIMIT, family, 1) | {7: {"sel": None, "cands": {11: cand((2,), (2,))}}}, bound=(family, LIMIT, 0, "open"), **who)
        add(heights=filled(LIMIT, family, 1) | {7: {"sel": 11, "cands": {11: cand((2,), (2,))}}}, bound=(family, LIMIT, 0, "selected"), **who)
        # The existing-candidate test over a tree of digests: first, inner, last, and absent ones.
        for size in (5, 30):
            digests = list(range(10, 10 + 2 * size, 2))
            for digest in (digests[0], digests[size // 2], digests[-1], 9, digests[size // 2] + 1, digests[-1] + 1):
                add(heights=filled(LIMIT, family, 1) | {7: {"sel": None, "form": "btree", "cands": {d: cand((2,), (2,)) for d in digests}}},
                    digest=digest, **who)
        rng = random.Random(28 + len(family))
        for n in range(8):
            signer = rng.choice((0, 5, 33, 63))
            count = LIMIT - n % 2
            add(heights=mixed(rng, count, family, signer), form=("flat", "btree")[n // 2 % 2], wrap=n, active=[signer], vset=[1, 2, signer],
                **{k: v and signer for k, v in ((k, v) for k, v in who.items() if v)}, **{k: v for k, v in who.items() if not v})
    # The key vote creates the candidate, so the address vote then bypasses the bound.
    add(heights=filled(LIMIT, "short", 1), bound=("short", LIMIT, 0, "none"))
    add(heights=filled(LIMIT, "long", 1), bound=("long", LIMIT, 0, "none"))
    # More than 1,100 heights: the first ten are collected and dropped.
    for n in (1100, 1101):
        for form, wrap in (("flat", 0), ("flat", 4), ("flat", n - 4), ("btree", 0)):
            heights = {h: {"sel": None, "cands": {}} for h in range(n - 1)}
            heights[5000] = {"sel": None, "cands": {11: cand((2,), (2,))}}
            add(heights=heights, form=form, height=5000, wrap=wrap)
    # Representation changes: 64 rows promote on a miss, a tree below 32 rows is rebuilt flat.
    for n in (31, 32, 33, 63, 64, 65):
        for form in ("flat", "btree"):
            for height in (3, 500):
                add(heights={h: {"sel": None, "cands": {}} for h in range(n)}, form=form, height=height)
            for digest in (3, 200):
                add(heights={7: {"sel": None, "form": form, "cands": {d: cand((2,)) for d in range(n)}}}, digest=digest)
            ids = [k for k in range(64) if k != 40][:n]
            for who in (3, 40):
                add(heights={7: {"sel": None, "cands": {11: cand(ids, ids, lform=form, sform=form)}}}, key=who, addr=who,
                    active=[3, 40], vset=[3, 40, 41], weights={}, total=1)
    # Selection with signer maps that stay trees, so the returned clones are trees too.
    ids = [k for k in range(64) if k != 40]
    for long, short in ((40, 40), (40, 3), (3, 40), (63, 63)):
        for form in ("flat", "btree"):
            for who in (dict(key=40, addr=None), dict(key=None, addr=40), dict(key=40, addr=40)):
                add(heights={7: {"sel": None, "cands": {11: cand(ids[:long], ids[:short], lform=form, sform=form)}}}, **who,
                    active=[40], vset=ids[:short] + [40, 41], fraction=0.5 if who["key"] else (short - 0.5) / (short + 2),
                    weights={k: 1 for k in ids[:long]} | {40: 3 * long if who["key"] else 0}, total=2 * long if who["key"] else long)
    # Empty tree maps.
    for key, addr in ((1, None), (None, 1)):
        add(heights={7: {"sel": None, "form": "btree", "cands": {}}, 8: {"sel": None, "cands": {4: cand(lform="btree", sform="btree")}}},
            key=key, addr=addr)
    rng = random.Random(115)
    for n in range(260):
        heights = {}
        for h in rng.sample(range(12), rng.choice((0, 1, 3, 6, 11))):
            cands = {d: cand(rng.sample(range(6), rng.randint(0, 5)), rng.sample(range(14), rng.randint(0, 7)), 1000 * (h + 1),
                             wrap=rng.randint(0, 3), spare=rng.randint(0, 2), lform=rng.choice(("flat", "flat", "btree")),
                             sform=rng.choice(("flat", "flat", "btree"))) for d in rng.sample(range(5), rng.randint(0, 4))}
            sel = rng.choice(sorted(cands)) if cands and rng.random() < 0.3 else None
            heights[h] = {"sel": sel, "cands": cands, "form": rng.choice(("flat", "btree")), "wrap": rng.randint(0, 3), "spare": rng.randint(0, 2)}
        weights = {k: rng.randint(0, 4) for k in range(6)}
        height, digest = rng.randint(0, 12), rng.randint(0, 5)
        if n % 4 and any(e["cands"] for e in heights.values()):         # vote on a stored candidate
            height = rng.choice(sorted(h for h, e in heights.items() if e["cands"]))
            digest = rng.choice(sorted(heights[height]["cands"]))
        add(heights=heights, form=rng.choice(("flat", "btree")), wrap=rng.randint(0, 3), spare=rng.randint(0, 2),
            fraction=base.FRACTIONS[n % len(base.FRACTIONS)], vset=rng.sample(range(14), rng.choice((0, 3, 8, 13))),
            active=rng.sample(range(6), 4), weights=weights, total=sum(weights.values()) + (n % 7 == 0),
            height=height, digest=digest, key=rng.choice((None, 0, 1, 2, 3, 4, 5)),
            addr=rng.choice([None] + list(range(14))), sig=5 + n)
    return out


# ------------------------------------------------------------------ report

def ids(d):
    return ",".join("%d=%d" % kv for kv in sorted(d.items()))


def state_text(heights):
    """height:selected[digest(long|short)...]; ids and signature tags."""
    return ";".join("%d:%s[%s]" % (h, "-" if e["sel"] is None else e["sel"], " ".join(
        "%d(%s|%s)" % (d, ids(c["long"]), ids(c["short"])) for d, c in sorted(e["cands"].items())))
        for h, e in sorted(heights.items()))


def vector(case, got):
    r = got["result"]
    opt = lambda v: "-" if v is None else str(v)  # noqa: E731
    return "\t".join((str(case["height"]), str(case["digest"]), opt(case["key"]), opt(case["addr"]), str(case["sig"]),
                      struct.pack(">d", case["fraction"]).hex(), ",".join(map(str, sorted(case["vset"]))),
                      ",".join(map(str, sorted(case["active"]))), ids(case["weights"]), str(case["total"]),
                      state_text(copy_heights(case)), state_text(plain(got["heights"])),
                      "-" if r is None else "%d(%s|%s)" % (r["digest"], ids(r["long"]), ids(r["short"]))))


def families(long, short):
    return "+".join(name for name, there in (("long", long), ("short", short)) if there) or "-"


def stored(got):
    """The families in which signer 1 is stored for digest 11 at height 7 after the vote."""
    c = got.get("heights", {}).get(7, {"cands": {}})["cands"].get(11, {"long": {}, "short": {}})
    return families(1 in c["long"], 1 in c["short"])


def outcome(case, got):
    if "halt" in got:
        return "halt"
    changed = plain(got["heights"]) != copy_heights(case)
    return ("selected" if got["result"] else "stored") if changed or got["result"] else "skipped"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--quick", action="store_true", help="no mutants, print the first mismatches")
    args = ap.parse_args()
    image = x.load_image()
    real = frozenset(image.starts) - {base.STAKE, MEMBER}
    slots_real = base.real_slots(image)
    if slots_real.get(MEMBER_SLOT) != MEMBER:
        raise SystemExit("0x64e6ac0 no longer relocates to 0x37141b0")
    grid = cases()
    seen, results = {b: set() for b in BODIES}, []
    mismatches = copy_diffs = 0
    halts = {}
    machines = {b: x.Machine(image) for b in BODIES}
    for n, case in enumerate(grid):
        pair = []
        for b in BODIES:
            m = machines[b]
            pair.append(run_body(image, b, case, m, real, slots_real))
            seen[b] |= m.seen
        first = pair[0]
        results.append(first)
        ok = check(case, first)
        if not ok:
            mismatches += 1
            if args.quick and mismatches < 6:
                print(n, {k: v for k, v in case.items() if k != "heights"}, str({k: v for k, v in first.items() if k != "heights"})[:900])
        if "halt" in first:
            halts[first["halt"]] = halts.get(first["halt"], 0) + 1
        copy_diffs += pair[0] != pair[1]
    negatives = {v: sum(not check(c, r, v) for c, r in zip(grid, results)) for v in VARIANTS}
    counts = {}
    for c, r in zip(grid, results):
        counts[outcome(c, r)] = counts.get(outcome(c, r), 0) + 1

    def reach(b, f):
        s, e = image.exact_fde(f)
        rows = x.decode_range(image, s, e)
        return {"instructions": len(rows), "reached": sum(r.va in seen[b] for r in rows)}
    callees = sorted({image.fde(va)[0] for va in seen[BODIES[0]]} - {BODIES[0]})
    summary = {
        "target_sha256": x.SHA256, "cases": len(grid), "mismatches_vs_model": mismatches, "copy_disagreements": copy_diffs,
        "halts": halts, "outcomes": dict(sorted(counts.items())),
        "bodies": {"%#x" % b: dict(reach(b, b), fde=["%#x" % v for v in image.exact_fde(b)], sha256=hashlib.sha256(bytes(
            image.blob[image.offset(b):image.offset(b) + image.exact_fde(b)[1] - b])).hexdigest()) for b in BODIES},
        "twin_shape": base.twin_shape(image, *BODIES),
        "executed_callees": {"%#x" % f: reach(BODIES[0], f) for f in callees},
        "negative_controls_caught_cases": negatives,
    }
    print(json.dumps({k: v for k, v in summary.items() if k != "executed_callees"}, indent=1))
    if args.quick:
        return 0
    # Flip each conditional jump of 0x28aeac0; the slow bound cases run only for mutants that survive the rest.
    small = [i for i, r in enumerate(results) if r.get("steps", STEPS) < 6_000]
    large = [i for i in range(len(grid)) if i not in set(small)]
    mutants = []
    for va, at, opcode in base.jcc_sites(image, BODIES[0]):
        reached, killer = va in seen[BODIES[0]], None
        if reached:
            m = x.Machine(image, {at: opcode ^ 1})
            for i in small + large:
                if not check(grid[i], run_body(image, BODIES[0], grid[i], m, real, slots_real)):
                    killer = i
                    break
        mutants.append((va, reached, killer))
    survived = ["%#x" % va for va, r, k in mutants if r and k is None]
    unexplained = [va for va, r, k in mutants if r and k is None and va not in DISCARDED]
    summary["mutants"] = {"sites": len(mutants), "killed": sum(k is not None for _, _, k in mutants), "survived_reached": survived,
                          "unreached": ["%#x" % va for va, r, _ in mutants if not r]}
    print(json.dumps(summary["mutants"], indent=1))
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "vectors.tsv": "height\tdigest\tkey\taddress\tsig\tfraction_bits\tvset\tactive\tweights\ttotal\tbefore\tafter\treturned\n"
                       + "".join(vector(c, r) + "\n" for c, r in zip(grid, results) if "halt" not in r and len(c["heights"]) <= 12
                                 and c["total"] == sum(c["weights"].values())
                                 and sum(len(e["cands"]) for e in c["heights"].values()) <= 60),
        "bound.tsv": "family\topen\tselected\tcandidate_at_7\tsigners\tstored\n" + "".join(
            "%s\t%d\t%d\t%s\t%s\t%s\n" % (c["bound"] + (families(c["key"], c["addr"]), stored(r)))
            for c, r in zip(grid, results) if "bound" in c),
        "mutants.tsv": "va\treached\tfirst_killing_case\n" + "".join("%#x\t%d\t%s\n" % (va, r, "-" if k is None else k) for va, r, k in mutants),
    }
    status = 0
    for name, text in files.items():
        if args.write:
            (HERE / name).write_text(text, encoding="utf-8")
        elif not (HERE / name).exists() or (HERE / name).read_text(encoding="utf-8") != text:
            print("differs: %s" % name)
            status = 1
    if unexplained or mismatches or copy_diffs or halts or not all(negatives.values()) or not summary["twin_shape"].get("shape_equal"):
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
