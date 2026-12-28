#!/usr/bin/env python3
"""RE-010 #3924: node #115 l1 vote tracker prune and what a block needs around arm 21.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.

* prune.tsv: 0x3cea030 (the retain that the timed bucket 0x422dbb0 runs) from entry to return, on compact, wrapped and
  B-tree vote maps. Interpreted: 0x3cea030, the compact arm 0x4550620, the map arm 0x3877970 with the B-tree removal
  0x35b90c0, and the chrono calls. Stubbed and recorded: the drops of a key and a value, memcpy, memmove, free and the
  Once behind 0x64df9f0.
* guard.tsv: the three begin-block copies from the load of the block time to the call of 0x422dbb0.
* the weight of arm 21 (0x36c5a80), and the witness bytes that make the map of vote C the reservation map of the spot
  token registration.
* mutants.tsv: every conditional jump reached in the retain bodies and the guard fragments, inverted.

Without --write the derived tables must equal the committed ones. Standard library only.

    python3 -B research/work-items/RE-010-node115-l1-vote-block/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

RECORD = HERE.parent / "RE-010-node115-vote-tracker-record" / "verify.py"
RECORD_SHA = "0bbea11ca028ecef4362874877c49b606a34dd45c9e7b058d493a27c21b4f19a"
if hashlib.sha256(RECORD.read_bytes()).hexdigest() != RECORD_SHA:
    raise SystemExit("the map builders changed: " + str(RECORD))
_spec = importlib.util.spec_from_file_location("vote_tracker_record", RECORD)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

RETAIN, RING, TREE, REMOVE, RUNNER = 0x3CEA030, 0x4550620, 0x3877970, 0x35B90C0, 0x422DBB0
SIZES = {RETAIN: 413, RING: 2239, TREE: 993, REMOVE: 946, RUNNER: 1039}
KEY_DROPS, VALUE_DROPS = (0x4535CB0, 0x3D111D0), (0x4534E00, 0x3D0FFE0)
ONCE_SLOT, ONCE_STATE, DAY_AT = 0x64DF9F0, 0x64F01D8, 0x459AC0
MAX = (95_745_399, 86_399, 999_999_999)
DAY = 86_400
NOW = (740_000, 43_200, 500_000_000)
# (first instruction, time, nanoseconds, mode byte, captures, tracker at state +, call)
GUARDS = {
    "central": (0x2BE5B68, 0x1C0, 0x458, 0x4058, 0x2BE5CE0),
    "timed": (0x54BCAE7, 0x1B8, 0x428, 0x4058, 0x54BCC5F),
    "recording": (0x54B0498, 0x210, 0x3B8, 0x4BC8, 0x54B0610),
}
NAME = b"validator_l1_vote_tracker_prune_expired"
WEIGHT = 0x36C5A80


class Called(Exception):
    pass


def ce(days):
    """(year, ordinal) of a day number, by bisection over days_from_ce."""
    lo, hi = -262_200, 262_200
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if V.days_from_ce(mid, 1) <= days else (lo, mid - 1)
    return lo, days - V.days_from_ce(lo, 1) + 1


def packed(t):
    return struct.pack("<III", V.ymdf(*ce(t[0])), t[1], t[2])


def shift(t, ns):
    whole = (t[0] * DAY + t[1]) * 10**9 + t[2] + ns
    secs, nanos = divmod(whole, 10**9)
    return secs // DAY, secs % DAY, nanos


def show(t):
    return "%d+%d.%09d" % t


HOUR = 3600 * 10**9
D_NS = DAY * 10**9
EDGES = (-HOUR, -1, 0, 1, HOUR, D_NS - 1, D_NS, D_NS + 1, 9 * D_NS)
SCENARIOS = []


def scenario(name, form, entries, now=NOW, once=3):
    SCENARIOS.append((name, form, now, once, entries))


def aged(ns, done, now=NOW):
    return shift(now, -ns), done


def scenarios():
    every = [aged(ns, done) for ns in EDGES for done in (0, 1)]
    old, live = aged(2 * D_NS, 0), aged(-HOUR, 0)
    done = aged(1, 1)
    for form in ("rows", "rows_wrapped", "tree", "tree1"):
        scenario("empty_" + form, form, [])
        for i, entry in enumerate(every):
            scenario("one_%s_%d" % (form, i), form, [entry])
        scenario("edges_" + form, form, every)
        for once in (0, 3):
            scenario("done_%s_once%d" % (form, once), form, [live, done, live, done], once=once)
        for label, items in (("none", [live] * 5), ("all", [old] * 5), ("first", [old] + [live] * 4),
                             ("last", [live] * 4 + [old]), ("inner", [live, old, old, live, live]),
                             ("ends", [old, live, live, live, done])):
            scenario("%s_%s" % (label, form), form, items)
        # expires + 86400 s saturates at NaiveDateTime::MAX.
        for label, now in (("max", MAX), ("below", shift(MAX, -1))):
            for back in (1, HOUR, D_NS - 1, D_NS, D_NS + 1):
                scenario("saturated_%s_%s_%d" % (form, label, back), form, [(shift(MAX, -back), 0)], now=now)
        scenario("unsaturated_" + form, form, [(MAX, 0), (MAX, 1)], now=MAX)
        first = (V.days_from_ce(-262143, 1), 0, 0)
        scenario("oldest_" + form, form, [(first, 0), (first, 1), live])
        rng = random.Random(3924)
        for n in (13, 40, 150):
            picks = [rng.choice((old, live, done, live)) for _ in range(n)]
            scenario("mixed_%s_%d" % (form, n), form, picks)
        scenario("clear_%s" % form, form, [old] * 40)


def machine(image, patches):
    m = Machine(image, patches)
    m.memory.reset()
    # A mutant that loops stops early; no run of the target on these rows comes near it.
    m.step_limit = 60_000 if patches else 4_000_000
    return m


def imports(m):
    def memcpy(mm):
        m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]
    for name in ("memcpy", "memmove"):
        slot = V.IMPORTS[name]
        m.memory.statics[slot] = 0x7700000000 + slot
        m.slots[0x7700000000 + slot] = memcpy


def key_text(m, at):
    r = m.memory.read
    return m.memory.bytes_at(r(at + 0x10, 8), r(at + 0x18, 8)).decode()


def prune(image, sc, patches=None, seen=None):
    name, form, now, once, entries = sc
    m = machine(image, patches)
    heap = V.Heap(m)
    rel = image.relative()
    log = {"key": [], "value": [], "once": 0}
    m.calls, m.slots = {}, {}
    imports(m)
    for slot, target in V.CHRONO_SLOTS.items():
        m.memory.statics[slot] = rel[slot]
        if rel[slot] != target:
            raise SystemExit("slot %#x" % slot)
    free = 0x64DF4A0
    m.memory.statics[free] = 0x7700000000 + free
    m.slots[0x7700000000 + free] = lambda mm: None
    m.memory.statics[ONCE_SLOT] = 0x7700000000 + ONCE_SLOT

    def call_once(mm):
        log["once"] += 1
    m.slots[0x7700000000 + ONCE_SLOT] = call_once
    m.memory.statics[ONCE_STATE] = once
    for va in KEY_DROPS:
        m.calls[va] = lambda mm: log["key"].append(key_text(m, mm.regs[RDI]))
    for va in VALUE_DROPS:
        m.calls[va] = lambda mm: log["value"].append(m.memory.read(mm.regs[RDI], 8))
    m.real = frozenset({RING, TREE, REMOVE, *REMOVAL, *V.CHRONO_SLOTS.values()})
    items = []
    for i, (expires, done) in enumerate(entries):
        value = bytearray([0x3E]) * V.VALUE
        struct.pack_into("<Q", value, 0, i)
        value[0x70:0x7C], value[0x7C] = packed(expires), done
        items.append((V.text_key(heap, V.D_WORD, b"k%03d" % i), bytes(value)))
    V.put_map(heap, V.TRACKER, form, items, V.MAP, V.ROW)
    m.memory.put_bytes(V.TIME, packed(now))
    m.memory.write(V.CLONE, 1, 4)
    m.run(RETAIN, {RDI: V.TRACKER, RSI: V.TIME, RDX: V.CLONE})
    if seen is not None:
        seen |= m.seen
    if ["k%03d" % i for i in log["value"]] != log["key"]:
        raise Halt("a key and another value were dropped")
    kept = []
    for k, v in V.read_map(m, V.TRACKER, V.MAP, V.ROW, V.KEY):
        text, i = key_text(m, k), m.memory.read(v, 8)
        if text != "k%03d" % i or m.memory.bytes_at(v, V.VALUE) != items[i][1]:
            raise Halt("row changed")
        kept.append(i)
    return [name, form, show(now), str(once), ",".join("%s/%d" % (show(t), d) for t, d in entries) or "-",
            ",".join(map(str, kept)) or "-", ",".join(str(int(k[1:])) for k in log["key"]) or "-", str(log["once"])]


# Callees of the B-tree removal (exact FDEs, found by following its calls).
REMOVAL = (0x35A9E60, 0x3527770, 0x352CC80,)
PRUNE_HEADER = "scenario\tform\tnow\tonce\tentries\tkept\tdropped\tonce_calls"
GUARD_HEADER = "copy\tperiod_ms\tlast\ttime\trun\tlast_after"
EPOCH = 719_163
GUARD_CASES = [
    (60_000, 0, (EPOCH, 0, 0)), (60_000, 0, (EPOCH, 59, 999_999_999)), (60_000, 0, (EPOCH, 60, 0)),
    (60_000, 1, (EPOCH, 60, 0)), (60_000, 1, (EPOCH, 119, 999_999_999)), (60_000, 1, (EPOCH, 120, 0)),
    (60_000, 9, (EPOCH, 120, 0)), (1, 999, (EPOCH, 0, 999_999_999)), (1, 999, (EPOCH, 1, 999_999)),
    (1, 999, (EPOCH, 1, 1_000_000)), (3_600_000, 0, NOW), (3_600_000, 499_188, NOW), (2**40, 0, NOW), (2**33, 0, NOW),
    (60_000, 0, (EPOCH - 1, 86_399, 0)), (60_000, 2**64 - 1, NOW), (1, 0, MAX), (7, 5, (1, 0, 0)),
    (60_000, 0, (V.days_from_ce(2024, 60), 1, 2)), (60_000, 0, (V.days_from_ce(-5, 200), 1, 2)),
]


def guard(image, copy, case, patches=None, seen=None):
    start, at, mode, tracker, call = GUARDS[copy]
    period, last, now = case
    m = machine(image, patches)
    state = HEAP_BASE + 0x40000
    captured = {}

    def runner(mm):
        r, top = m.memory.read, mm.regs[RSP]
        run, captures = mm.regs[RDI], mm.regs[RSI]
        if m.memory.bytes_at(r(run, 8), r(run + 8, 8)) != NAME:
            raise Halt("name")
        if r(captures, 8) != state + tracker or m.memory.bytes_at(r(captures + 8, 8), 12) != packed(now):
            raise Halt("captures")
        if r(r(captures + 0x10, 8), 1) != 4 or not top:
            raise Halt("mode")
        captured["run"], captured["last"] = r(run + 0x20, 1), r(state + tracker + 0x28, 8)
        raise Called
    m.calls = {RUNNER: runner}
    m.slots, m.real = {}, frozenset()
    m.memory.put_bytes(state, bytes([0x77]) * 0x5000)
    m.memory.write(state + tracker + 0x20, 8, period)
    m.memory.write(state + tracker + 0x28, 8, last)
    frame = bytearray(0x600)
    struct.pack_into("<Q", frame, 0x18, state)
    frame[at:at + 12], frame[mode] = packed(now), 4
    # run() pushes the words below its return address, so word 0 of the frame is that address.
    words = struct.unpack("<%dQ" % (len(frame) // 8), frame)[1:]
    try:
        m.run(start, {}, stack=words)
    except Called:
        pass
    if seen is not None:
        seen |= m.seen
    if not captured:
        raise Halt("0x422dbb0 was not called")
    return [copy, str(period), str(last), show(now), str(captured["run"]), str(captured["last"])]


def rows(derive, items, patches=None, seen=None):
    out = []
    for item in items:
        try:
            out.append("\t".join(derive(item, patches, seen)))
        except (Halt, struct.error, AssertionError) as error:
            out.append("halt:%s" % error)
    return out


def prune_rows(image, patches=None, seen=None):
    return rows(lambda sc, p, s: prune(image, sc, p, s), SCENARIOS, patches, seen)


def guard_rows(image, patches=None, seen=None, copies=GUARDS):
    cases = [(copy, case) for copy in copies for case in GUARD_CASES]
    return rows(lambda c, p, s: guard(image, c[0], c[1], p, s), cases, patches, seen)


def jumps(image, start, end):
    for insn in decode_range(image, start, end):
        if insn.op == "jcc":
            at = insn.va
            byte = image.blob[image.offset(at)]
            yield (at + 1, image.blob[image.offset(at + 1)]) if byte == 0x0F else (at, byte)


def mutants(image, base_prune, base_guard, seen):
    small = [sc for sc in SCENARIOS if len(sc[4]) < 20]
    index = {sc[0]: i for i, sc in enumerate(SCENARIOS)}
    lines = ["function\tjump\tchanged_rows"]
    for va, end in ((RETAIN, 0x3CEA1B4), (RING, 0x4550D9D), (TREE, 0x3877D51)):
        for at, byte in jumps(image, va, end):
            head = at - 1 if image.blob[image.offset(at - 1)] == 0x0F and byte >= 0x80 else at
            if head not in seen:
                lines.append("%#x\t%#x\tnot reached" % (va, head))
                continue
            got = rows(lambda sc, p, s: prune(image, sc, p, s), small, {at: byte ^ 1})
            lines.append("%#x\t%#x\t%d" % (va, head, sum(g != base_prune[index[sc[0]]] for g, sc in zip(got, small))))
    for copy, (start, _, _, _, call) in GUARDS.items():
        base = [row for row in base_guard if row.startswith(copy)]
        for at, byte in jumps(image, start, call):
            head = at - 1 if image.blob[image.offset(at - 1)] == 0x0F and byte >= 0x80 else at
            if head not in seen:
                lines.append("%s\t%#x\tnot reached" % (copy, head))
                continue
            got = guard_rows(image, {at: byte ^ 1}, copies=(copy,))
            lines.append("%s\t%#x\t%d" % (copy, head, sum(a != b for a, b in zip(got, base))))
    return lines


def weight(image):
    m = machine(image, None)
    m.calls, m.slots, m.real = {}, {}, frozenset()
    at = HEAP_BASE + 0x1000
    m.memory.put_bytes(at, bytes([0x5A]) * 0x200)
    m.memory.write(at, 8, 0x86 + 21)
    return m.run(WEIGHT, {RDI: at})


WITNESS = {
    0x2C54F1C: ("4981c690000000", "the registration gets the state + 0x90"),
    0x3C48E2F: ("498dbea8020000", "it looks the reserved name up at its +0x2a8, the state + 0x338"),
    0x3C49000: ("498db6a8020000", "and removes the name there"),
    0x2913950: ("4981c638030000", "vote C writes the state + 0x338"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    for va, size in SIZES.items():
        start, end = image.exact_fde(va)
        if (start, end) != (va, va + size):
            raise SystemExit("FDE %#x" % va)
    print("exact FDEs:", " ".join("%#x:%d" % row for row in SIZES.items()))
    if image.relative().get(0x64E7D08) != 0x3C48B40:
        raise SystemExit("registration slot")
    for va, (code, what) in WITNESS.items():
        at = image.offset(va)
        if image.blob[at:at + len(code) // 2].hex() != code:
            raise SystemExit("witness %#x" % va)
        print("%#x: %s" % (va, what))
    day = struct.unpack("<d", image.blob[image.offset(DAY_AT):image.offset(DAY_AT) + 8])[0]
    print("grace 0x459ac0: %r s; weight of arm 21: %d" % (day, weight(image)))
    scenarios()
    seen = set()
    pruned, guarded = prune_rows(image, None, seen), guard_rows(image, None, seen)
    for row in pruned + guarded:
        if "halt:" in row:
            raise SystemExit(row)
    tables = {
        "prune.tsv": [PRUNE_HEADER] + pruned,
        "guard.tsv": [GUARD_HEADER] + guarded,
        "mutants.tsv": mutants(image, pruned, guarded, seen),
    }
    for name, lines in tables.items():
        text = "\n".join(lines) + "\n"
        if args.write:
            (HERE / name).write_text(text, encoding="utf-8")
        elif (HERE / name).read_text(encoding="utf-8") != text:
            raise SystemExit(name + " differs from the derived table")
        print("%s: %d rows %s" % (name, len(lines) - 1, "written" if args.write else "match"))
    counts = [line.split("\t")[2] for line in tables["mutants.tsv"][1:]]
    print("inverted jumps: %d change rows, %d change none, %d not reached" % (
        sum(c not in ("0", "not reached") for c in counts), counts.count("0"), counts.count("not reached")))


if __name__ == "__main__":
    main()
