#!/usr/bin/env python3
"""Interpret the node #115 perp fill-event chain: producers 0x276d4d0 / 0x5b02270 build the event
vector from a slice of fills, and the event processors 0x2419810 / 0x593a7a0 / 0x593b2f0 consume
it and call the volume writer 0x44896f0 (slot 0x64e5b40).

The shared offline interpreter tools/x86_115.py walks the pinned bytes; the binary is never
executed. Interpreted as target code: the producers, the processors, the slice clones
0x2370c80 -> 0x294b130 and 0x4fcef30, and the side-record clones 0x296d3c0 and 0x50a8630.
Hooked: allocation (0x64df480, 0x64df590), deallocation (0x64df4a0), memcpy (0x64df508), the
event vector growth slot 0x64e5a28, the status drop 0x44e0810 (checked to see tag 0x156), the
writer slot 0x64e5b40 and the two calls after it (0x64e5b48, 0x64e5b50), the output pushes
(0x282c3a0, 0x5b65890, 0x51f9c70), the r8d-only call (0x2321a30, 0x5b118c0; not reached) and the
drops at return (0x2779680, 0x59cf230, 0x2822f50, 0x594c310). MIT licensed.
"""

import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FILL, EVENT = 0x278, 0x2B8
SLOT_ALLOC, SLOT_ALLOC_SMALL, SLOT_FREE, SLOT_COPY = 0x64DF480, 0x64DF590, 0x64DF4A0, 0x64DF508
SLOT_OOM, SLOT_GROW = 0x64DF498, 0x64E5A28
SLOT_WRITER, SLOT_AFTER1, SLOT_AFTER2 = 0x64E5B40, 0x64E5B48, 0x64E5B50
STATUS_DROP = 0x44E0810
MARKS = {slot: x.MARK_BASE + 0x100 * (i + 1) for i, slot in enumerate(
    (SLOT_ALLOC, SLOT_ALLOC_SMALL, SLOT_FREE, SLOT_COPY, SLOT_OOM, SLOT_GROW, SLOT_WRITER, SLOT_AFTER1,
     SLOT_AFTER2))}

# Producers: entry, the 0x2321a30-style call made only for a nonzero r8d, the drop at return.
PRODUCERS = {"0x276d4d0": (0x276D4D0, 0x2321A30, 0x2779680), "0x5b02270": (0x5B02270, 0x5B118C0, 0x59CF230)}
# Processors: entry, output push, drop at return, exchange offsets (DEX array, DEX count, tracker).
PROCESSORS = {
    "0x2419810": (0x2419810, 0x282C3A0, 0x2822F50, 0x7C8, 0x7D0, 0x7D8),
    "0x593a7a0": (0x593A7A0, 0x5B65890, 0x594C310, 0x7C8, 0x7D0, 0x7D8),
    "0x593b2f0": (0x593B2F0, 0x51F9C70, 0x594C310, 0x1338, 0x1340, 0x1348),
}
# Interpreted as target code: the slice clone, its extend loop and the side-record clones.
REAL = frozenset((0x2370C80, 0x294B130, 0x4FCEF30, 0x296D3C0, 0x50A8630))
PAIRS = (("0x276d4d0", "0x2419810"), ("0x5b02270", "0x593a7a0"), ("0x5b02270", "0x593b2f0"))

H = x.HEAP_BASE
DEX, EXCHANGE, EXTRA, VEC, FILLS, ROWS, BUMP = H, H + 0x1000, H + 0x6000, H + 0x6100, H + 0x8000, H + 0x7000, H + 0x20000
DEX_INDEX = 1
ASSET_COUNT = 4
USED = 0x200000
I64_MIN = 1 << 63
TAIL = bytes(range(0xC0, 0xC0 + 33))


def require(condition, label):
    if not condition:
        raise ValueError(label)


def user(fill, side):
    return bytes([0x30 + 0x10 * fill + side]) * 19 + bytes([0xA0 + side])


def side_record(fill, side):
    """A 0x120-byte side record as 0x22efec0 writes it (+0 = 1, +0x30 = 2, user at +0xf8)."""
    rec = bytearray(0x120)
    struct.pack_into("<QQ", rec, 0, 1, 0x1000 * (fill + 1) + side)
    struct.pack_into("<QQQ", rec, 0x20, 0, 0x77 + side, 2)
    struct.pack_into("<Q", rec, 0x58, I64_MIN)
    struct.pack_into("<Q", rec, 0xB8, I64_MIN)
    struct.pack_into("<Q", rec, 0xF0, 0xF0F0 + fill)
    rec[0xF8:0x10C] = user(fill, side)
    rec[0x10C] = 0
    return bytes(rec)


def px(fill):
    return 0x2400 + fill


def fill_bytes(fill, marker, asset):
    """A fill as the match step 0x23f5460 writes it: sides at +0/+0x120, the taker's +0x50 at
    +0x240, the asset at +0x248, +0x260 = 0 (0x23f622a), +0x268/+0x270 from exchange +0x60/+0x68,
    marker +0x274 (0x23f6252). The producers' copy swaps +0x240 and +0x248 (pshufd 0x4e at
    0x294b2e6), and the processors swap them back for the writer."""
    data = bytearray(side_record(fill, 0) + side_record(fill, 1) + bytes(0x38))
    struct.pack_into("<QQQQ", data, 0x240, px(fill), asset, 0x2500 + fill, 0x2580 + fill)
    struct.pack_into("<QQI", data, 0x260, 0, 0x2680 + fill, 0x2700 + fill)
    data[0x274] = marker
    return bytes(data)


# (label, [(marker, asset)], r8d, r9d)
CASES = [
    ("two fills, markers 0 and 1", [(0, 10_003), (1, 20_001)], 0, 0),
    ("three fills, markers 1, 0, 255", [(1, 3), (0, 2), (255, 10_000)], 0, 0x44332211),
    ("no fills", [], 0, 0),
]


class Run:
    def __init__(self, image, patches=None):
        self.m = m = x.Machine(image, patches)
        m.step_limit = 2_000_000
        mem = m.memory
        mem.reset(USED)
        mem.statics.update({slot: mark for slot, mark in MARKS.items()})
        m.slots.update({MARKS[SLOT_ALLOC]: self.on_alloc, MARKS[SLOT_ALLOC_SMALL]: self.on_alloc,
                        MARKS[SLOT_FREE]: self.on_free, MARKS[SLOT_COPY]: self.on_copy,
                        MARKS[SLOT_OOM]: self.on_oom, MARKS[SLOT_GROW]: self.on_grow,
                        MARKS[SLOT_WRITER]: self.on_writer, MARKS[SLOT_AFTER1]: self.on_after1,
                        MARKS[SLOT_AFTER2]: self.on_after2})
        m.calls[STATUS_DROP] = self.on_status_drop
        m.real = REAL
        self.bump = BUMP
        self.log = []

    # -- allocation and copies --------------------------------------------------------------
    def on_alloc(self, m):
        size = m.regs[x.RDI]
        require(0 < size < 0x40000, "allocation size")
        at = self.bump
        self.bump = (self.bump + size + 0xF) & ~0xF
        require(self.bump < H + USED, "heap exhausted")
        m.regs[x.RAX] = at

    def on_free(self, m):
        self.log.append(("free", m.regs[x.RSI]))

    def on_copy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        require(count < 0x10000, "memcpy size")
        m.memory.copy(dst, src, count)
        m.regs[x.RAX] = dst

    def on_oom(self, m):
        raise x.Halt("allocation failure path")

    def on_grow(self, m):
        vec = m.regs[x.RDI]
        cap, ptr, length = (m.memory.read(vec + 8 * i, 8) for i in range(3))
        require(length == cap, "growth only when full")
        new_cap = max(4, cap * 2)
        at = self.bump
        self.bump = (self.bump + new_cap * EVENT + 0xF) & ~0xF
        if cap:
            m.memory.copy(at, ptr, cap * EVENT)
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, at)

    def on_status_drop(self, m):
        require(m.memory.read(m.regs[x.RDI], 2) == 0x156, "status drop on tag 0x156")

    # -- processor boundaries ----------------------------------------------------------------
    def on_writer(self, m):
        dex, fill, side, tracker = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX] & x.MASK[4], m.regs[x.RCX]
        mem = m.memory
        self.log.append(("writer", dex, side, tracker, mem.bytes_at(fill + 0xF8, 20), mem.bytes_at(fill + 0x218, 20),
                         mem.read(fill + 0x274, 1), (mem.read(fill + 0x240, 8), mem.read(fill + 0x248, 8)),
                         mem.read(fill + 0x268, 8),
                         mem.read(fill + 0x270, 4), mem.read(fill, 8), mem.read(fill + 0x120, 8)))

    def on_after1(self, m):
        self.log.append(("after1", m.regs[x.RDI], m.regs[x.RSI], m.memory.bytes_at(m.regs[x.RDX], 20)))
        m.regs[x.RAX], m.regs[x.RDX] = 0xAAAA0001, 0xAAAA0002
        m.keep_rdx = True

    def on_after2(self, m):
        self.log.append(("after2", m.regs[x.RDI], m.regs[x.RSI] & x.MASK[4], m.memory.read(m.regs[x.RDX] + 0x274, 1)))

    def on_push(self, m):
        event = m.regs[x.RSI]
        self.log.append(("push", m.memory.read(event, 8)))

    def on_drop(self, m):
        self.log.append(("drop",))

    def on_flag_call(self, m):
        # Only reached for a nonzero r8d (not used by the cases): a 24-byte value for the tag-5 event.
        for i in range(3):
            m.memory.write(m.regs[x.RDI] + 8 * i, 8, 0x5050 + i)

    # -- runs ---------------------------------------------------------------------------------
    def produce(self, name, fills, r8d, r9d):
        start, flag_call, drop = PRODUCERS[name]
        m, mem = self.m, self.m.memory
        for i, (marker, asset) in enumerate(fills):
            mem.put_bytes(FILLS + FILL * i, fill_bytes(i, marker, asset))
        # DEX asset rows (0x60 bytes, value at +0x20), read when fill +0x260 is zero.
        for i in range(ASSET_COUNT):
            mem.put_bytes(ROWS + 0x60 * i, struct.pack("<4Q", 0, 0, 0, 0) + struct.pack("<Q", 0x5100 + i) + bytes(0x38))
        mem.write(DEX + 0x150, 8, ROWS)
        mem.write(DEX + 0x158, 8, ASSET_COUNT)
        mem.put_bytes(EXTRA, TAIL)
        mem.write(VEC, 8, 0)
        mem.write(VEC + 8, 8, 8)
        mem.write(VEC + 16, 8, 0)
        m.calls[flag_call] = self.on_flag_call
        if drop:
            m.calls[drop] = self.on_drop
        args = {x.RDI: DEX, x.RSI: FILLS, x.RDX: len(fills), x.RCX: EXTRA, x.R8: r8d, x.R9: r9d}
        m.run(start, args, (VEC,))
        cap, ptr, length = (mem.read(VEC + 8 * i, 8) for i in range(3))
        events = []
        for i in range(length):
            at = ptr + EVENT * i
            tag = mem.read(at, 8)
            row = {"tag": tag}
            if tag == 8:
                row.update(side=mem.read(at + 8 + 0x282, 1), extra=mem.read(at + 8 + 0x280, 2),
                           marker=mem.read(at + 8 + 0x274, 1), users=(mem.bytes_at(at + 8 + 0xF8, 20),
                                                                      mem.bytes_at(at + 8 + 0x218, 20)),
                           value=mem.read(at + 8 + 0x278, 8), tail=mem.bytes_at(at + 8 + 0x283, 33),
                           words=(mem.read(at + 8 + 0x240, 8), mem.read(at + 8 + 0x248, 8)))
            events.append(row)
        return events

    def process(self, name):
        start, push, drop, dex_array, dex_count, tracker = PROCESSORS[name]
        m, mem = self.m, self.m.memory
        mem.put_bytes(EXCHANGE, bytes(0x1400))
        mem.write(EXCHANGE + dex_array, 8, DEX - DEX_INDEX * 0x510)
        mem.write(EXCHANGE + dex_count, 8, DEX_INDEX + 1)
        m.calls[push] = self.on_push
        m.calls[drop] = self.on_drop
        self.log = []
        m.run(start, {x.RDI: VEC, x.RSI: DEX_INDEX, x.RDX: EXCHANGE}, ())
        out = []
        for row in self.log:
            if row[0] == "writer":
                _, dex, side, tracker_at, u0, u1, marker, asset, time, date, w0, w1 = row
                require(dex == DEX and tracker_at == EXCHANGE + tracker, "writer DEX and tracker")
                out.append(("writer", side, u0, u1, marker, asset, time, date, w0, w1))
            elif row[0] == "after1":
                require(row[1] == DEX, "after1 DEX")
                out.append(("after1", row[2], row[3]))
            elif row[0] == "after2":
                require(row[1] == DEX, "after2 DEX")
                out.append(("after2", row[2], row[3]))
            elif row[0] in ("push", "drop"):
                out.append(row)
        return out


def expected_writer_calls(fills):
    rows = []
    for i, (marker, asset) in enumerate(fills):
        for side in (0, 1):
            rows.append(("writer", side, user(i, 0), user(i, 1), marker, (px(i), asset), 0x2680 + i, 0x2700 + i, 1, 1))
    return rows


def run_case(image, case, producer, processor, patches=None):
    label, fills, r8d, r9d = case
    run = Run(image, patches)
    events = run.produce(producer, fills, r8d, r9d)
    calls = run.process(processor)
    return events, calls, frozenset(run.m.seen)


def hexed(value):
    return value.hex() if isinstance(value, bytes) else value


def record(events, calls):
    """JSON rows: the tag-8 events and every hooked call the processor made, in order."""
    rows = {"events": [], "calls": []}
    for ev in events:
        rows["events"].append({k: ([hexed(u) for u in v] if isinstance(v, tuple) else hexed(v))
                               for k, v in sorted(ev.items())})
    for call in calls:
        rows["calls"].append([hexed(v) if not isinstance(v, tuple) else list(v) for v in call])
    return rows


def check_case(case, producer, events, calls):
    label, fills, r8d, r9d = case
    tags = [e["tag"] for e in events]
    require(tags == [6, 8, 8] * len(fills), "%s %s: event tags %r" % (producer, label, tags))
    for i, (marker, asset) in enumerate(fills):
        for side in (0, 1):
            ev = events[3 * i + 1 + side]
            row = 0x5100 + asset % 10_000
            per_side = (r9d >> (16 * side)) & 0xFFFF
            require((ev["side"], ev["marker"], ev["users"], ev["value"], ev["extra"], ev["words"])
                    == (side, marker, (user(i, 0), user(i, 1)), row, per_side, (asset, px(i))),
                    "%s %s: fill %d side %d event %r" % (producer, label, i, side, ev))
            require(ev["tail"] == TAIL, "event tail bytes")
    writers = [c for c in calls if c[0] == "writer"]
    require(writers == expected_writer_calls(fills), "%s %s: writer calls %r" % (producer, label, writers))
    # After each writer call: 0x64e5b48 with the fill asset word and the side's user, then
    # 0x64e5b50 with the side and the fill.
    seq = [c for c in calls if c[0] in ("writer", "after1", "after2")]
    for k in range(0, len(seq), 3):
        w, a1, a2 = seq[k:k + 3]
        require(a1[0] == "after1" and a2[0] == "after2", "call order")
        require(a1[1] == w[5][1] and a1[2] == (w[2] if w[1] == 0 else w[3]), "0x64e5b48 arguments")
        require(a2[1] == w[1] and a2[2] == w[4], "0x64e5b50 arguments")
    pushes = [c for c in calls if c[0] == "push"]
    require(len(pushes) == 3 * len(fills), "one output push per event")


# One-byte controls: (pair index, address, original, replacement, label). Each must make at
# least one case fail its check on the pair it patches.
CONTROLS = [
    (0, 0x276DD45, 0x01, 0x00, "0x276dd3e stores side 0 for the second tag-8 event"),
    (0, 0x276DB0F, 0x08, 0x07, "0x276db07 tags the side-0 event 7"),
    (0, 0x276DD7A, 0x08, 0x07, "0x276dd72 tags the side-1 event 7"),
    (0, 0x276DA4E, 0x64, 0x65, "0x276da4b writes the side-0 marker to fill +0x275"),
    (0, 0x276DB54, 0x34, 0x35, "0x276db50 stages the side-1 marker from clone +0x275"),
    (0, 0x2419C30, 0xEA, 0xE9, "0x2419c2b reads the side from payload +0x281"),
    (0, 0x2419E3C, 0x84, 0x85, "0x2419e3b inverts the word-0 == 2 writer skip"),
    (1, 0x5B02E9D, 0x01, 0x00, "0x5b02e96 stores side 0 for the second tag-8 event"),
    (1, 0x593ABB0, 0xEA, 0xE9, "0x593abab reads the side from payload +0x281"),
    (2, 0x593B700, 0xEA, 0xE9, "0x593b6fb reads the side from payload +0x281"),
]
# Masked: moving the side-1 marker store to +0x275 changes nothing, because the side-0 store at
# 0x276da4b already left the same marker at +0x864 in the shared buffer at rsp+0x5f0.
MASKED = [(0, 0x276DCBF, 0x64, 0x65, "0x276dcbc writes the side-1 marker to fill +0x275")]


def check(image):
    """Interpret every pair on every case; return the records, per-function coverage and the
    controls, each of which must change at least one case."""
    records, coverage = {}, {}
    for producer, processor in PAIRS:
        key = "%s->%s" % (producer, processor)
        records[key] = {}
        for case in CASES:
            events, calls, seen = run_case(image, case, producer, processor)
            check_case(case, producer, events, calls)
            records[key][case[0]] = record(events, calls)
            for name, start in ((producer, PRODUCERS[producer][0]), (processor, PROCESSORS[processor][0])):
                lo, hi = image.fde(start)
                coverage.setdefault(name, set()).update(va for va in seen if lo <= va < hi)
    controls = []
    for pair, address, original, replacement, label in CONTROLS:
        require(image.blob[image.offset(address)] == original, "control byte %#x" % address)
        producer, processor = PAIRS[pair]
        failed = []
        for case in CASES:
            try:
                events, calls, _ = run_case(image, case, producer, processor, {address: replacement})
                check_case(case, producer, events, calls)
            except (ValueError, x.Halt, x.EvidenceError) as error:
                failed.append("%s: %s" % (case[0], str(error).split(":")[0][:60]))
        require(failed, "control not detected: " + label)
        controls.append({"pair": "%s->%s" % PAIRS[pair], "address": "%#x" % address, "patch": "%02x->%02x" % (
            original, replacement), "label": label, "failed": failed})
    for pair, address, original, replacement, label in MASKED:
        require(image.blob[image.offset(address)] == original, "masked byte %#x" % address)
        producer, processor = PAIRS[pair]
        key = "%s->%s" % PAIRS[pair]
        for case in CASES:
            events, calls, _ = run_case(image, case, producer, processor, {address: replacement})
            check_case(case, producer, events, calls)
            require(record(events, calls) == records[key][case[0]], "masked control changed: " + label)
        controls.append({"pair": key, "address": "%#x" % address, "patch": "%02x->%02x" % (original, replacement),
                         "label": label, "failed": [], "masked": True})
    return records, {name: len(vas) for name, vas in sorted(coverage.items())}, controls
