#!/usr/bin/env python3
"""RE-009 #3923: execute the #115 quorum-threshold setters 0x54cf1b0 / 0x54cf3c0 and the
dispatchers they call, 0x54cae80 / 0x54ca6b0, through to the recheck bodies.

Each setter takes `(S, selector: u8, xmm0, xmm1)`. It writes the f64 pair (xmm0, xmm1) to one or
more places in S chosen by the selector (a 4-entry jump table), then calls the dispatcher with the
same `(S, selector)`. Selectors 2 and 3 of the dispatcher call the recheck bodies 0x5afa5d0 /
0x5afa3b0 with `(S + tracker, S, S + stake, &(S + vset))`. Selectors 0 and 1 go to other
quorum objects and are only bounded here (first callee and its arguments).

The script runs everything in the shared offline interpreter tools/x86_115.py from the target
bytes: setters, dispatchers, recheck bodies, producers and all their callees, except what the
recheck packet RE-009-i3923-hash-signature-recheck-115 already serves from Python (allocator,
memcmp/memcpy, the 20-byte sort, the Once slot and the shared stake check 0x36c7f70 with
RE-008's `2*total < 3*S`). It reuses that packet's fixtures, model and 381 cases by importing its
verify.py (pinned by SHA-256 below). It also runs the caller snippet that clamps the pair before
the setter call (0x538d337 in 0x538cd30 and 0x5398157 in 0x5397b50). The binary is never run.

    python3 -B research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import json
import math
import pathlib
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

# Offsets in S that the execution establishes (each is checked by observed reads/writes).
LAYOUTS = {
    0x54CF1B0: {"dispatch": 0x54CAE80, "table": 0x926B0C, "dispatch_table": 0x926A70, "size": 0x4100,
                "vset": 0xDB8, "stake": 0x3F08, "trackers": {2: (0x3D98, 0x5AFA5D0), 3: (0x3E50, 0x5AFA3B0)},
                "pairs": {0: 0xBF0, 1: 0x4088, 2: 0x3DD0, 3: 0x3E88}, "map": 0x4058, "flag": 0x4098,
                "case0": 0xBB8, "case0_callee": 0x36879A0, "case1_callee": 0x5B94490},
    0x54CF3C0: {"dispatch": 0x54CA6B0, "table": 0x926B1C, "dispatch_table": 0x926A44, "size": 0x4C80,
                "vset": 0x1928, "stake": 0x4A78, "trackers": {2: (0x4908, 0x5AFA5D0), 3: (0x49C0, 0x5AFA3B0)},
                "pairs": {0: 0x1760, 1: 0x4BF8, 2: 0x4940, 3: 0x49F8}, "map": 0x4BC8, "flag": 0x4C08,
                "case0": 0x1728, "case0_callee": 0x36879A0, "case1_callee": 0x5B8B5A0},
}
CLAMPS = {0x538D337: (0x538CD30, 0x54CF1B0), 0x5398157: (0x5397B50, 0x54CF3C0)}
MAP_ROW = 0x130
ROW_PAIR = 0xE8
U64 = (1 << 64) - 1


class Stop(Exception):
    pass


def f2b(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def b2f(b):
    return struct.unpack("<d", struct.pack("<Q", b))[0]


def fkey(v):
    """Printable, bit-exact float label."""
    return "%r/%016x" % (v, f2b(v))


def setup(m, real, slots_real):
    m.memory.reset()
    m.memory.statics.clear()
    heap = rv.Heap(m)
    m.slots = {}
    m.memory.statics.update(slots_real)
    for i, (slot, role) in enumerate(rv.GOT.items()):
        m.memory.statics[slot] = rv.FAKE + 0x10 * i
        m.slots[rv.FAKE + 0x10 * i] = getattr(heap, role)
    m.memory.statics[rv.ONCE_STATE] = 0
    m.real = real
    m.calls = {rv.STAKE: heap.stake}
    return heap


def fill(m, at, size, seed):
    for i in range(size):
        m.memory.write(at + i, 1, (i * 7 + seed) & 0xFF)


def spans(before, after, base=0):
    out = []
    for i, (p, q) in enumerate(zip(before, after)):
        if p != q:
            if out and out[-1][1] == base + i:
                out[-1][1] = base + i + 1
            else:
                out.append([base + i, base + i + 1])
    return out


def covered(diff, allowed):
    return all(any(a <= lo and hi <= b for a, b in allowed) for lo, hi in diff)


# ------------------------------------------------------------------ selectors 2 / 3: full recheck

def stale_of(n, frac):
    """A stale +0x38 value that differs from the new one (so a body reading the old field fails)."""
    for cand in (2.0, 0.0, 0.5, 1.0 / 3.0, 1.0):
        if f2b(cand) != f2b(frac) and not (math.isnan(frac) and cand == 2.0):
            return cand
    return 2.0


def run_full(image, setter, sel, case, n, machine, real, slots_real):
    lay = LAYOUTS[setter]
    toff, body = lay["trackers"][sel]
    m = machine
    heap = setup(m, real, slots_real)
    heap.case = case
    m.memory.statics[rv.ONCE_STATE] = case.get("once", 0)
    size = lay["size"]
    S = heap.take(size, False)
    fill(m, S, size, 3 + sel)
    tracker = S + toff
    for i in range(0xB8):
        m.memory.write(tracker + i, 1, 0xC0 ^ i)
    stale, stale2 = stale_of(n, case["fraction"]), -7.25
    m.memory.write(tracker + 0x38, 8, f2b(stale))
    m.memory.write(tracker + 0x40, 8, f2b(stale2))
    m.memory.write(tracker + 0x80, 8, case["wm"])
    m.memory.write(tracker + 0x90, 1, case.get("sealed", 0))
    m.memory.write(tracker + 0x91, 1, 1)
    m.memory.put_bytes(tracker + 0x92, rv.digest(rv.BOUNDARY_DIGEST))
    heap.tag = "storage"
    entries = case["entries"]
    if case["form"] == "btree":
        words = rv.write_height_btree(heap, entries)
    else:
        def row(at, e):
            m.memory.write(at, 8, e["h"])
            rv.write_value(heap, at + 8, e)
        words = rv.write_flat(heap, entries, 0x50, row, case.get("wrap", 0), case.get("spare", 0))
    rv.write_words(m, tracker + 0x18, words)
    heap.tag = "schedule"
    rv.write_words(m, tracker + 0x60, rv.write_schedule(heap, case["scheduled"]))
    heap.tag = "fixed"
    # ctx is S itself: seal height S+0x10, time S+0x60 (u64) / S+0x68 (u32).
    m.memory.write(S + 0x10, 8, case["seal_at"])
    secs, nanos = case["now"]
    m.memory.write(S + 0x60, 8, secs)
    m.memory.write(S + 0x68, 4, nanos)
    m.memory.write(S + lay["stake"] + 0x58, 8, 0xE90C)
    ref = rv.write_vset(heap, case["vset"])
    holder = m.memory.read(ref, 8)
    m.memory.put_bytes(S + lay["vset"], m.memory.bytes_at(holder, 0x18))
    before = m.memory.bytes_at(S, size)
    new, new2 = case["fraction"], case.get("prune_fraction", 0.0)
    m.xmm = [x.POISON | x.POISON << 64] * 16
    m.xmm[0], m.xmm[1] = f2b(new), f2b(new2)
    m.steps = 0
    m.rows = None
    entered = []
    m.entered = entered
    try:
        m.run(setter, {x.RDI: S, x.RSI: sel})
    except (x.Halt, x.EvidenceError, x.Panicked) as err:
        return {"halt": str(err)}
    except (KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
        return {"halt": "%s: %s" % (type(err).__name__, err)}
    after = m.memory.bytes_at(S, size)
    try:
        hform, hrows, hstorage = rv.read_heights(m, tuple(m.memory.read(tracker + 0x18 + 8 * i, 8) for i in range(4)))
        sform, srows, sstorage = rv.read_schedule(m, tuple(m.memory.read(tracker + 0x60 + 8 * i, 8) for i in range(4)))
    except x.Halt as err:
        return {"halt": str(err)}
    heights = [(h, None if val[0x20] else rv.DIGEST_ID.get(val[0x21:0x41], -1)) for h, val in hrows]
    schedule = [(h, struct.unpack_from("<QI", val, 0)) for h, val in srows]
    t = toff
    allowed = [(t + 0x18, t + 0x38), (t + 0x38, t + 0x48), (t + 0x60, t + 0x88), (t + 0x90, t + 0xB2)]
    diff = spans(before, after)
    code_live = {p for p in heap.live if p >= rv.CODE_BASE}
    kept = {h for h, _ in hrows}
    return {
        "heights": heights,
        "schedule": schedule,
        "watermark": struct.unpack_from("<Q", after, t + 0x80)[0],
        "seal": (after[t + 0x90], after[t + 0x91]),
        "pair": (struct.unpack_from("<Q", after, t + 0x38)[0], struct.unpack_from("<Q", after, t + 0x40)[0]),
        "pair_expected": (f2b(new), f2b(new2)),
        "stale": stale,
        "boundary_digest_kept": after[t + 0x92:t + 0xB2] == before[t + 0x92:t + 0xB2],
        "s_writes_inside_tracker": covered(diff, allowed),
        "s_diff": [["%#x" % a, "%#x" % b] for a, b in diff if not covered([(a, b)], allowed)],
        "body_entered": m.entered,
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


class Machine(rv.Machine):
    """Records which recheck body is entered and with which arguments (relative to S)."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.entered = []
        self.base = None

    def step(self, row):
        if row.va in (0x5AFA3B0, 0x5AFA5D0):
            r = self.regs
            self.entered.append((row.va, r[x.RDI], r[x.RSI], r[x.RDX], self.memory.read(r[x.RCX], 8)))
        return super().step(row)


def check_full(case, setter, sel, res, fraction=None):
    if "halt" in res:
        return False
    lay = LAYOUTS[setter]
    toff, body = lay["trackers"][sel]
    want = rv.model(dict(case, fraction=case["fraction"] if fraction is None else fraction))
    got = {k: [tuple(r) if isinstance(r, list) else r for r in res[k]] for k in ("heights", "producer_rows", "stake_calls")}
    got["schedule"] = [(h, tuple(v)) for h, v in res["schedule"]]
    got["watermark"] = res["watermark"]
    got["seal"] = tuple(res["seal"])
    if len(res["body_entered"]) != 1:
        return False
    va, t, ctx, stake, vset = res["body_entered"][0]
    S = t - toff
    args_ok = (va == body and ctx == S and stake == S + lay["stake"] and vset == S + lay["vset"])
    return (args_ok and all(got[k] == want[k] for k in rv.CHECKED)
            and tuple(res["pair"]) == tuple(res["pair_expected"])
            and res["once_calls"] == case.get("once", 0) * len(want["producer_rows"])
            and res["boundary_digest_kept"] and res["s_writes_inside_tracker"] and not res["dealloc_errors"]
            and res["code_live_is_map_storage"] and res["row_allocations_follow_rows"] and res["borrowed_inputs_live"])


# ------------------------------------------------------------------ selectors 0 / 1: bounded

def run_bounded(image, setter, sel, rows, form, flag, real, slots_real, patches=None, pair=(0.625, -3.5)):
    """Setter + dispatcher for selector 0 or 1. The dispatcher's first callee for the selector is
    stopped and its arguments recorded; nothing beyond it is claimed."""
    lay = LAYOUTS[setter]
    m = x.Machine(image, patches)
    heap = setup(m, real - {lay["case0_callee"], lay["case1_callee"]}, slots_real)
    size = lay["size"]
    S = heap.take(size, False)
    fill(m, S, size, 11 + sel)
    cap, head = rows + (form == "spare"), (rows // 2 if form == "wrap" else 0)
    buf = heap.take(max(cap, 1) * MAP_ROW, False)
    fill(m, buf, max(cap, 1) * MAP_ROW, 0x29)
    rv.write_words(m, S + lay["map"], (cap, buf if cap else 8, head, rows))
    m.memory.write(S + lay["flag"], 1, flag)
    stopped = []

    def stop(name):
        def hook(mm):
            r = mm.regs
            if name == "case0":
                stopped.append((name, r[x.RSI] - S, r[x.RDX] - S, mm.memory.read(r[x.RCX], 8) - S))
            else:
                stopped.append((name,))
            raise Stop()
        return hook
    m.calls[lay["case0_callee"]] = stop("case0")
    m.calls[lay["case1_callee"]] = stop("case1")
    before, rbefore = m.memory.bytes_at(S, size), m.memory.bytes_at(buf, max(cap, 1) * MAP_ROW)
    m.xmm = [x.POISON | x.POISON << 64] * 16
    m.xmm[0], m.xmm[1] = f2b(pair[0]), f2b(pair[1])
    try:
        m.run(setter, {x.RDI: S, x.RSI: sel})
        status = "returned"
    except Stop:
        status = "stopped"
    except (x.Halt, x.EvidenceError, x.Panicked, KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
        return {"halt": str(err)}
    after, rafter = m.memory.bytes_at(S, size), m.memory.bytes_at(buf, max(cap, 1) * MAP_ROW)
    code_live = [p for p in heap.live if p >= rv.CODE_BASE]
    return {
        "status": status,
        "stopped": stopped,
        "s_diff": [["%#x" % a, "%#x" % b] for a, b in spans(before, after)],
        "row_diff": [["%#x" % a, "%#x" % b] for a, b in spans(rbefore, rafter)],
        "rows_written": sorted(r for r in range(max(cap, 1)) if cap and
                               rafter[r * MAP_ROW + ROW_PAIR:r * MAP_ROW + ROW_PAIR + 16] == struct.pack("<dd", *pair)),
        "rows_expected": sorted({(head + i) % cap for i in range(rows)}) if cap else [],
        "row_diff_inside_pairs": covered(spans(rbefore, rafter), [(r * MAP_ROW + ROW_PAIR, r * MAP_ROW + ROW_PAIR + 16)
                                                                   for r in range(max(cap, 1))]),
        "seen": m.seen,
        "pair_bits": [struct.unpack_from("<Q", after, lay["pairs"][sel])[0], struct.unpack_from("<Q", after, lay["pairs"][sel] + 8)[0]],
        "code_live_after": len(code_live),
        "dealloc_errors": heap.errors,
    }


def expect_bounded(setter, sel, rows, form, flag, res, pair=(0.625, -3.5)):
    if "halt" in res:
        return False
    lay = LAYOUTS[setter]
    p = lay["pairs"][sel]
    s_ok = covered([(int(a, 16), int(b, 16)) for a, b in res["s_diff"]], [(p, p + 16)])
    if not s_ok or res["pair_bits"] != [f2b(pair[0]), f2b(pair[1])] or res["dealloc_errors"]:
        return False
    if sel == 0:
        return (res["status"] == "stopped" and res["stopped"] == [("case0", lay["case0"], lay["stake"], lay["vset"])]
                and res["row_diff"] == [])
    rows_ok = res["rows_written"] == res["rows_expected"] and res["row_diff_inside_pairs"]
    if flag:
        return rows_ok and res["status"] == "stopped" and [s[0] for s in res["stopped"]] == ["case1"]
    return rows_ok and res["status"] == "returned" and not res["stopped"] and res["code_live_after"] == 0


# ------------------------------------------------------------------ caller clamp snippet

FINITE_MAX = 0x7FEFFFFFFFFFFFFF


def clamp_model(x3, x1):
    a3 = f2b(x3) & 0x7FFFFFFFFFFFFFFF
    if a3 > FINITE_MAX:
        f = 1.0
    else:
        hi = 0.0 if 0.0 > x3 else x3      # maxsd xmm2(=0.0), xmm3
        f = 0.7 if 0.7 < hi else hi        # minsd xmm0(=0.7), xmm2
    s = x1 if (f2b(x1) & 0x7FFFFFFFFFFFFFFF) < 0x7FF0000000000000 else 1.0
    return f2b(f), f2b(s)


def run_clamp(image, site, x3, x1, sel):
    fn, setter = CLAMPS[site]
    m = x.Machine(image)
    m.memory.reset()
    m.real = frozenset()
    got = []

    def hook(mm):
        got.append((mm.xmm[0] & x.MASK[8], mm.xmm[1] & x.MASK[8], mm.regs[x.RDI], mm.regs[x.RSI] & 0xFF))
        raise Stop()
    m.calls = {setter: hook}
    m.xmm = [x.POISON | x.POISON << 64] * 16
    m.xmm[3], m.xmm[1] = f2b(x3), f2b(x1)
    # rsp+0x10 = S, rsp+0x18 = selector byte (stack slots above the sentinel push)
    try:
        m.run(site, {}, stack=(0xAAAA, 0x5100DEAD0000, sel | 0x4242424242424200))
    except Stop:
        pass
    return got


# ------------------------------------------------------------------ static facts

def jump_table(image, base, n):
    o = image.offset(base)
    return ["%#x" % (base + struct.unpack_from("<i", image.blob, o + 4 * i)[0]) for i in range(n)]


def twin_diff(image, a, b):
    sa, ea = image.exact_fde(a)
    sb, eb = image.exact_fde(b)
    ra, rb = x.decode_range(image, sa, ea), x.decode_range(image, sb, eb)
    out = {"bytes": [ea - sa, eb - sb], "instructions": [len(ra), len(rb)]}
    if len(ra) != len(rb):
        out["same_shape"] = False
        return out
    kinds = {"rel32_target": 0, "rip_displacement": 0, "other_operand": 0}
    for p, q in zip(ra, rb):
        if p.data == q.data:
            continue
        if p.size != q.size or p.op != q.op:
            out["same_shape"] = False
            out["first"] = "%#x" % p.va
            return out
        if p.op in ("call", "jmp", "jcc"):
            kinds["rel32_target"] += 1
        elif p.rip_at is not None:
            kinds["rip_displacement"] += 1
        else:
            kinds["other_operand"] += 1
    out["same_shape"] = True
    out["differing_instructions"] = kinds
    return out


def jcc_sites(image, start):
    return rv.jcc_sites(image, start)


def sha(image, start):
    s, e = image.exact_fde(start)
    return hashlib.sha256(bytes(image.blob[image.offset(s):image.offset(s) + e - s])).hexdigest()


# ------------------------------------------------------------------ main

PAIRS = (0.0, -0.0, 0.25, 0.7, 1.0, -1.5, 5e-324, 1e308, float("inf"), float("-inf"), float("nan"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    real = frozenset(image.starts) - {rv.STAKE}
    slots_real = rv.real_slots(image)
    grid = rv.cases()
    lines, mismatches, halts, stale_caught = [], 0, 0, 0
    seen = {}
    totals = {"runs": 0, "producer_rows": 0, "stake_calls": 0, "seals": 0}
    results = {}
    for setter in LAYOUTS:
        for sel in (2, 3):
            mach = Machine(image)
            mach.seen = set()
            for n, case in enumerate(grid):
                res = run_full(image, setter, sel, case, n, mach, real, slots_real)
                results[(setter, sel, n)] = res
                ok = check_full(case, setter, sel, res)
                totals["runs"] += 1
                halts += "halt" in res
                mismatches += not ok
                if "halt" not in res:
                    totals["producer_rows"] += len(res["producer_rows"])
                    totals["stake_calls"] += len(res["stake_calls"])
                    totals["seals"] += tuple(res["seal"]) == (1, 0)
                    if not check_full(case, setter, sel, res, fraction=res["stale"]):
                        stale_caught += 1
                lines.append("\t".join(str(v) for v in (
                    "%#x" % setter, sel, n, fkey(case["fraction"]), fkey(res.get("stale", float("nan"))),
                    ",".join(str(r[0]) for r in res.get("producer_rows") or []),
                    ",".join("%d:%s" % (h, "-" if d is None else d) for h, d in res.get("heights", [])),
                    "halt" if "halt" in res else "%d" % res["steps"], int(ok))))
            seen[(setter, sel)] = mach.seen
    # Negative controls on the full runs.
    def swapped(setter, sel, n, res):
        """Wrong layout: the other tracker of the same S."""
        other = 5 - sel
        lay = LAYOUTS[setter]
        if "halt" in res or len(res["body_entered"]) != 1:
            return False
        va, t, ctx, stake, vset = res["body_entered"][0]
        return va == lay["trackers"][other][1] and t - ctx == lay["trackers"][other][0]
    negatives = {
        "read_stale_fraction": stale_caught,
        "swap_trackers": sum(1 for (s, sel, n), r in results.items() if not swapped(s, sel, n, r)),
        "pair_order_swapped": sum(1 for r in results.values() if "halt" not in r and tuple(r["pair"]) != tuple(r["pair_expected"][::-1])),
    }
    # Selector 0 / 1 bounded runs.
    bounded, bounded_bad = [], 0
    setter_seen = {s: set(seen[(s, 2)]) | set(seen[(s, 3)]) for s in LAYOUTS}
    for setter in LAYOUTS:
        for sel, rows, form, flag in ([(0, 0, "flat", 0)] + [(1, r, f, g) for r in (0, 1, 2, 3, 5) for f in ("flat", "wrap", "spare") for g in (0, 1)]):
            for pair in ((0.625, -3.5), (float("nan"), -0.0)):
                res = run_bounded(image, setter, sel, rows, form, flag, real, slots_real, pair=pair)
                ok = expect_bounded(setter, sel, rows, form, flag, res, pair)
                bounded_bad += not ok
                if "seen" in res:
                    setter_seen.setdefault(setter, set()).update(res.pop("seen"))
                bounded.append({"setter": "%#x" % setter, "selector": sel, "rows": rows, "form": form, "flag": flag,
                                "pair": [fkey(p) for p in pair], "ok": ok,
                                "status": res.get("status", res.get("halt")), "stopped": res.get("stopped"),
                                "rows_written": res.get("rows_written")})
    # Caller clamp.
    clamp_rows, clamp_bad = [], 0
    for site in CLAMPS:
        for x3 in PAIRS + (0.69999, 0.70000001, 3.0):
            for x1 in PAIRS:
                got = run_clamp(image, site, x3, x1, 3)
                want = clamp_model(x3, x1)
                ok = len(got) == 1 and (got[0][0], got[0][1]) == want and got[0][2] == 0x5100DEAD0000 and got[0][3] == 3
                clamp_bad += not ok
                clamp_rows.append("%#x\t%s\t%s\t%s\t%s\t%d" % (site, fkey(x3), fkey(x1),
                                                                fkey(b2f(got[0][0])) if got else "-",
                                                                fkey(b2f(got[0][1])) if got else "-", int(ok)))
    # Clamp negative controls: wrong reconstructions caught by the executed results.
    def clamp_variant(v, x3, x1):
        f, s = clamp_model(x3, x1)
        if v == "nonfinite_to_cap" and (f2b(x3) & 0x7FFFFFFFFFFFFFFF) > FINITE_MAX:
            f = f2b(0.7)
        if v == "no_upper_cap" and (f2b(x3) & 0x7FFFFFFFFFFFFFFF) <= FINITE_MAX:
            f = f2b(0.0 if 0.0 > x3 else x3)
        if v == "negative_zero_to_zero" and f2b(x3) == f2b(-0.0):
            f = f2b(0.0)
        if v == "second_not_defaulted" and (f2b(x1) & 0x7FFFFFFFFFFFFFFF) >= 0x7FF0000000000000:
            s = f2b(x1)
        return f, s
    clamp_neg = {}
    for v in ("nonfinite_to_cap", "no_upper_cap", "negative_zero_to_zero", "second_not_defaulted"):
        caught = 0
        for site in CLAMPS:
            for x3 in PAIRS + (0.69999, 0.70000001, 3.0):
                for x1 in PAIRS:
                    got = run_clamp(image, site, x3, x1, 3)
                    caught += bool(got) and (got[0][0], got[0][1]) != clamp_variant(v, x3, x1)
        clamp_neg[v] = caught
    # Mutation: flip each conditional jump of both setters on a sample of full and bounded runs.
    sample = [n for n in range(len(grid)) if n % 9 == 0 or 33 <= n < 81 and n % 3 == 0]
    mutants = []
    for setter in LAYOUTS:
        for va, at, opcode in jcc_sites(image, setter):
            patches = {at: opcode ^ 1}
            killed = 0
            mach = Machine(image, patches)
            for sel in (2, 3):
                for n in sample[:20]:
                    if not check_full(grid[n], setter, sel, run_full(image, setter, sel, grid[n], n, mach, real, slots_real)):
                        killed += 1
            for sel, rows, form, flag in ((0, 0, "flat", 0), (1, 0, "flat", 0), (1, 3, "wrap", 0), (1, 2, "spare", 1)):
                res = run_bounded(image, setter, sel, rows, form, flag, real, slots_real, patches)
                killed += not expect_bounded(setter, sel, rows, form, flag, res)
            mutants.append({"setter": "%#x" % setter, "va": "%#x" % va, "killed": killed, "reached": va in setter_seen[setter]})
    fdes = {}
    for a in (0x54CF1B0, 0x54CF3C0, 0x54CAE80, 0x54CA6B0, 0x538CD30, 0x5397B50):
        s, e = image.exact_fde(a)
        fdes["%#x" % a] = {"fde": ["%#x" % s, "%#x" % e], "bytes": e - s, "sha256": sha(image, a)}
    reached = {}
    for (setter, sel), s in seen.items():
        lay = LAYOUTS[setter]
        for fn in (setter, lay["dispatch"]):
            a, b = image.exact_fde(fn)
            reached.setdefault("%#x" % fn, set()).update(v for v in s if a <= v < b)
    summary = {
        "target_sha256": x.SHA256,
        "recheck_packet_verify_sha256": RECHECK_SHA256,
        "functions": fdes,
        "jump_tables": {"%#x" % LAYOUTS[s]["table"]: jump_table(image, LAYOUTS[s]["table"], 4) for s in LAYOUTS}
        | {"%#x" % LAYOUTS[s]["dispatch_table"]: jump_table(image, LAYOUTS[s]["dispatch_table"], 4) for s in LAYOUTS},
        "twins": {"0x54cf1b0~0x54cf3c0": twin_diff(image, 0x54CF1B0, 0x54CF3C0),
                  "0x54cae80~0x54ca6b0": twin_diff(image, 0x54CAE80, 0x54CA6B0)},
        "layouts": {"%#x" % s: {k: (("%#x" % v) if isinstance(v, int) else
                                    {str(kk): (["%#x" % w for w in vv] if isinstance(vv, tuple) else "%#x" % vv) for kk, vv in v.items()})
                                for k, v in lay.items()} for s, lay in LAYOUTS.items()},
        "full_runs": totals,
        "full_mismatches": mismatches,
        "full_halts": halts,
        "negative_controls_caught_runs": negatives,
        "bounded_runs": len(bounded),
        "bounded_failures": bounded_bad,
        "clamp_runs": len(clamp_rows),
        "clamp_failures": clamp_bad,
        "clamp_negative_controls_caught": clamp_neg,
        "dispatcher_instructions_reached_by_selectors_2_3": {k: len(v) for k, v in reached.items()},
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed"]),
                    "survived_reached": [r["setter"] + ":" + r["va"] for r in mutants if r["reached"] and not r["killed"]],
                    "unreached": [r["setter"] + ":" + r["va"] for r in mutants if not r["reached"]]},
    }
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "cases.tsv": "setter\tselector\tcase\tnew_fraction\tstale_fraction\tselected\theights_after\tsteps\tmodel_ok\n"
                     + "\n".join(lines) + "\n",
        "bounded.json": json.dumps(bounded, indent=0, sort_keys=True) + "\n",
        "clamp.tsv": "site\txmm3\txmm1\tpair_0x38\tpair_0x40\tmodel_ok\n" + "\n".join(clamp_rows) + "\n",
        "mutants.tsv": "setter\tva\treached\tkilled_runs\n" + "\n".join("%s\t%s\t%d\t%d" % (r["setter"], r["va"], r["reached"], r["killed"]) for r in mutants) + "\n",
    }
    status = 0
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print("differs: %s" % name)
            status = 1
    print(json.dumps({k: summary[k] for k in ("full_runs", "full_mismatches", "full_halts", "negative_controls_caught_runs",
                                               "bounded_runs", "bounded_failures", "clamp_runs", "clamp_failures",
                                               "clamp_negative_controls_caught", "mutants", "twins", "jump_tables")}, indent=1))
    if (mismatches or halts or bounded_bad or clamp_bad or not all(negatives.values()) or not all(clamp_neg.values())
            or summary["mutants"]["survived_reached"]):
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
