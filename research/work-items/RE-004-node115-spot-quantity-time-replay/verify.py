#!/usr/bin/env python3
"""RE-004 #3908: replay node #115 0x2d30eb0 from its entry, including the next-time selection.

Reads the pinned ELF as data and interprets its instructions with tools/x86_115.py; the
captured binary is never executed. 0x2d30eb0 runs from its entry with the VecDeque search
0x24cd630 and the clock helpers behind slots 0x64e0f70 (0x15ed960), 0x64e0f78 (0x162a9a0),
0x64e0aa0 (0x16290d0), 0x64e0fc0 (0x162a290) and 0x64e7858 (0x63f08e0) all run from their own
bytes. Stubs: the account helpers 0x2dba200/0x2423d30 (the second returns the store
descriptor), the signal call 0x2d32af0 and the queue call 0x24b96e0, which record their
arguments and return. One instruction form the shared interpreter lacks, cvtsi2sd from a
32-bit register (0x2d31185), is decoded locally here.

Results are compared with an independent Python reading and written as vectors that
src/node115-spot-scalar-conversions/tests/time_vectors.rs replays through side_two_times
and SideTwoStore::dispatch_quantities. Byte patches, data substitutions and spec mutants are
negative controls: each must change at least one vector.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TSV = ROOT / "src/node115-spot-scalar-conversions/tests/time_vectors.tsv"
RECORDS = HERE / "records.json"

FN, SEARCH, PREP, DESCRIBE, SIGNAL, QUEUE = 0x2d30eb0, 0x24cd630, 0x2dba200, 0x2423d30, 0x2d32af0, 0x24b96e0
HELPER_SLOTS = {0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0, 0x64e0fc0: 0x162a290,
                0x64e7858: 0x63f08e0}
FDE = {FN: 0x2d3152e, SEARCH: 0x24cd74b, PREP: 0x2dba5d8, DESCRIBE: 0x2423e7c, SIGNAL: 0x2d32dde,
       QUEUE: 0x24b989e, 0x15ed960: 0x15edb81, 0x162a9a0: 0x162ab02, 0x16290d0: 0x16292fc,
       0x162a290: 0x162a42b, 0x63f08e0: 0x63f0957}
CALLS = [(0x2d30ee9, PREP), (0x2d30ef1, DESCRIBE), (0x2d30f82, SEARCH), (0x2d31455, SIGNAL), (0x2d31517, QUEUE)]
SLOT_CALLS = [(0x2d30fff, 0x64e0f70), (0x2d3105c, 0x64e0f78), (0x2d310c7, 0x64e0aa0), (0x2d31156, 0x64e0fc0),
              (0x2d311bc, 0x64e7858), (0x2d3122e, 0x64e0f70), (0x2d31281, 0x64e0f78), (0x2d312f1, 0x64e0aa0)]
PERIOD, NANOS_F, INF_AT, MINUTE, CLOCK_MAX_AT = 0x458cd8, 0x458d50, 0x459010, 0x459718, 0x4679d0
DATA = {PERIOD: 30.0, NANOS_F: 1e9, INF_AT: math.inf, MINUTE: 60.0}
ANCHORS = [
    (0x2d30fe4, "418b442450"),  # mov eax,[r12+0x50] | stored time nanoseconds (value +80)
    (0x2d30fed, "498b442448"),  # mov rax,[r12+0x48] | stored date and seconds (value +72)
    (0x2d30ff7, "f20f1005d97c72fd"),  # movsd xmm0,[0x458cd8] | 30.0 seconds
    (0x2d3101b, "49beffffffffffffff7f"),  # movabs r14,i64::MAX | nanosecond saturation
    (0x2d31028, "490f43ce"),  # cmovae rcx,r14
    (0x2d3102f, "490f45ce"),  # cmovne rcx,r14 | high product word nonzero
    (0x2d310ee, "488d2ddb6873fd"),  # lea rbp,[0x4679d0] | maximum clock fallback
    (0x2d31122, "413b4060"),  # cmp eax,[r8+0x60] | candidate date vs context date
    (0x2d31126, "0f9cc0"),  # setl al | signed date order
    (0x2d3112f, "413b4064"),  # cmp eax,[r8+0x64] | seconds
    (0x2d31133, "0f92c0"),  # setb al | unsigned
    (0x2d3113c, "39442408"),  # cmp [rsp+0x8],eax | nanoseconds
    (0x2d31140, "720d"),  # jb adjust | strictly earlier only
    (0x2d3114f, "498d7860"),  # lea rdi,[r8+0x60] | context clock
    (0x2d31153, "4889e6"),  # mov rsi,rsp | candidate
    (0x2d31185, "f20f2ace"),  # cvtsi2sd xmm1,esi | 32-bit form, decoded locally
    (0x2d31189, "f20f5e0dbf7b72fd"),  # divsd xmm1,[0x458d50] | nanoseconds / 1e9
    (0x2d31199, "f20f5fc8"),  # maxsd xmm1,xmm0 | clamp at 0.0
    (0x2d3119d, "660f2e0d6b7e72fd"),  # ucomisd xmm1,[0x459010] | infinity
    (0x2d311a7, "f20f5e0d297b72fd"),  # divsd xmm1,[0x458cd8] | periods
    (0x2d311d0, "f20f5905007b72fd"),  # mulsd xmm0,[0x458cd8] | whole periods back to seconds
    (0x2d31318, "488d2db16673fd"),  # lea rbp,[0x4679d0]
    (0x2d31338, "8b442408"),  # mov eax,[rsp+0x8]
    (0x2d3133c, "894208"),  # mov [rdx+0x8],eax | time stored at value +72
    (0x2d31343, "488902"),  # mov [rdx],rax
]
PATCHES = {
    "date setl -> setg": {0x2d31127: 0x9f},
    "seconds setb -> seta": {0x2d31134: 0x97},
    "nanoseconds jb -> jae": {0x2d31140: 0x73},
    "nanosecond saturation inverted (cmovne -> cmove)": {0x2d31031: 0x44},
    "period count not scaled (mulsd -> nops)": {0x2d311d0: 0x90, 0x2d311d1: 0x90, 0x2d311d2: 0x90,
                                                     0x2d311d3: 0x90, 0x2d311d4: 0x90, 0x2d311d5: 0x90,
                                                     0x2d311d6: 0x90, 0x2d311d7: 0x90},
}
def bits(number):
    return struct.unpack("<Q", struct.pack("<d", number))[0]


# Data words served instead of the file bytes (qword reads at exactly these addresses).
SUBSTITUTIONS = {"period 30.0 -> 31.0": {PERIOD: bits(31.0)},
                 "maximum clock seconds 86399 -> 86398": {CLOCK_MAX_AT: 0x0001517E7FFFD6DE}}

UNREACHED = [(0x2d30f5c, 0x2d30f60), (0x2d311ca, 0x2d311d0), (0x2d311f8, 0x2d31207), (0x2d31214, 0x2d31219),
             (0x2d31472, 0x2d31483), (0x2d31490, 0x2d31495)]
MAX = (1 << 64) - 1
NS = 10 ** 9
DAY = 86400
MIN_YEAR, MAX_YEAR = -262143, 262142
CLOCK_MAX = (0x7FFFD6DE, 86399, 999999999)
I64 = (1 << 63) - 1
H = x.HEAP_BASE
DESC, ARG1, ARG2, CTX, OUTV, RING, TREE = H, H + 0x100, H + 0x200, H + 0x400, H + 0x600, H + 0x3000, H + 0x4000
VALUE, ENTRY = 104, 112
USED = 0x10000


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


class Machine(x.Machine):
    """Adds the 32-bit-source cvtsi2sd form (F2 0F 2A /r without REX.W)."""

    def step(self, row):
        if row.op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            value = self.get(row.b, 4)
            self.set_low(row.a[1], x.to_bits(float(value - (1 << 32) if value >> 31 else value)))
            return row.next
        return super().step(row)


# ------------------------------------------------------------------ independent reading of the clock

def leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def year_flags(year):
    """Bit 3 set for a common year; low bits name the weekday of the previous 31 December."""
    days = days_before(year) - 1  # day 0 is Monday 0001-01-01
    return (0 if leap(year) else 8) | ((days % 7 + 6) % 7 + 1)


def days_before(year):
    p = year - 1
    return 365 * p + p // 4 - p // 100 + p // 400


def date_word(year, ordinal):
    require(1 <= ordinal <= 366 if leap(year) else 1 <= ordinal <= 365, "ordinal")
    return ((year << 13) | (ordinal << 4) | year_flags(year)) & 0xFFFFFFFF


def day_number(date):
    signed = date - (1 << 32) if date >> 31 else date
    return days_before(signed >> 13) + ((date >> 4) & 511) - 1


def date_of(day):
    cycles, rest = divmod(day, 146097)
    y = min(rest // 365, 399)
    while 365 * y + y // 4 - y // 100 + y // 400 > rest:
        y -= 1
    year = cycles * 400 + y + 1
    if not MIN_YEAR <= year <= MAX_YEAR:
        return None
    return date_word(year, rest - (365 * y + y // 4 - y // 100 + y // 400) + 1)


def clock_add(clock, secs, nanos):
    """Valid clock plus a nonnegative (seconds, nanoseconds < 1e9); None outside the year range."""
    date, s, frac = clock
    if frac >= NS:
        if secs == 0 and frac + nanos < 2 * NS:
            return date, s, frac + nanos  # stays inside the leap second
        frac -= NS
    total, frac = s + secs, frac + nanos
    if frac >= NS:
        frac, total = frac - NS, total + 1
    date = date_of(day_number(date) + total // DAY)
    return None if date is None else (date, total % DAY, frac)


def seconds_since(later, earlier, mut=frozenset()):
    """Signed difference as binary64 seconds: whole seconds plus nanoseconds / 1e9."""
    secs = (day_number(later[0]) - day_number(earlier[0])) * DAY + later[1] - earlier[1]
    if later[1] > earlier[1] and earlier[2] >= NS:
        secs += 1
    elif later[1] < earlier[1] and later[2] >= NS and "leap_uncorrected" not in mut:
        secs -= 1
    frac = later[2] - earlier[2]
    secs, frac = secs + frac // NS, frac % NS
    if secs < 0 and frac > 0:
        secs, frac = secs + 1, frac - NS
    return float(secs) + float(frac) / 1e9


def order(clock):
    date = clock[0] - (1 << 32) if clock[0] >> 31 else clock[0]
    return date, clock[1], clock[2]


def next_time(stored, context, mut=frozenset()):
    period = 31.0 if "period31" in mut else 30.0
    first = clock_add(stored, int(period), 0) or (stored if "first_keeps_stored" in mut else CLOCK_MAX)
    earlier = order(first) < order(context) if "unsigned_date" not in mut else first < context
    if not earlier:
        return first
    elapsed = max(seconds_since(context, first, mut), 0.0)
    periods = math.floor(elapsed / period) if "floor" in mut else math.ceil(elapsed / period)
    steps = int(periods * period)
    nanos = steps * NS if "no_saturation" in mut else min(steps * NS, I64)
    return clock_add(first, nanos // NS, nanos % NS) or CLOCK_MAX


def advance(value, key, time, account):
    """advance_side_two: time store, saturating count, threshold and whole-minute limit."""
    value = bytearray(value)
    value[72:84] = struct.pack("<III", *time)
    word = lambda at: int.from_bytes(value[at:at + 8], "little")  # noqa: E731
    count = min(word(64) + 1, MAX)
    seconds = struct.unpack("<d", value[16:24])[0]
    minutes = seconds / 60.0
    whole = 0
    if math.isfinite(minutes) and minutes != 0.0 and abs(minutes) >= 2.2250738585072014e-308:
        whole = 0 if minutes < 0 else min(int(minutes), MAX) if minutes < 18446744073709551616.0 else MAX
    limit = min(2 * whole + 1, MAX)
    value[64:72] = count.to_bytes(8, "little")
    if word(48) >= word(8) or count > limit:
        return bytes(value), "signal", None
    entry = key.to_bytes(8, "little") + struct.pack("<III", *time) + account
    return bytes(value), "queue", entry


# ------------------------------------------------------------------ inputs

def random_clock(rng, leap_second=0.08):
    roll = rng.random()
    if roll < 0.25:
        year = rng.choice([MIN_YEAR, MIN_YEAR + 1, -1, 0, 1, 1600, 1900, 1969, 1970, 2000, 2023, 2024, 2100,
                           2400, MAX_YEAR - 1, MAX_YEAR])
    elif roll < 0.7:
        year = rng.randrange(1960, 2200)
    else:
        year = rng.randrange(MIN_YEAR, MAX_YEAR + 1)
    last = 366 if leap(year) else 365
    ordinal = rng.choice([1, 2, 59, 60, last - 1, last, rng.randint(1, last)])
    secs = rng.choice([0, 1, 59, 86339, 86369, 86370, 86399, rng.randrange(DAY)])
    frac = rng.choice([0, 1, 999999999, rng.randrange(NS)])
    if secs % 60 == 59 and rng.random() < leap_second:
        frac += NS
    return date_word(year, ordinal), secs, frac


def from_seconds(total, frac):
    """Clock for whole seconds counted from day 0, clamped into the year range."""
    lo, hi = days_before(MIN_YEAR) * DAY, (days_before(MAX_YEAR + 1)) * DAY - 1
    total = max(lo, min(total, hi))
    return date_of(total // DAY), total % DAY, frac


def make_context(rng, stored):
    base = day_number(stored[0]) * DAY + stored[1]
    first = clock_add(stored, 30, 0) or CLOCK_MAX
    kind = rng.choice(["first", "first", "near", "near", "within", "day", "days", "years", "far", "extreme",
                       "random"])
    frac = rng.choice([0, 1, 999999999, stored[2] % NS, rng.randrange(NS)])
    if kind == "first":
        delta = rng.choice([0, 0, -1, 1, NS - 1, -(NS - 1)])
        nanos = first[2] + delta
        secs = day_number(first[0]) * DAY + first[1] + nanos // NS
        if first == CLOCK_MAX:
            return first
        return from_seconds(secs, nanos % NS)
    if kind == "near":
        return from_seconds(base + rng.randint(-5, 95), frac)
    if kind == "within":
        return from_seconds(base + rng.randint(30, 3600), frac)
    if kind == "day":
        return from_seconds(base + rng.randint(-DAY, 2 * DAY), frac)
    if kind == "days":
        return from_seconds(base + rng.randint(-10 ** 7, 10 ** 9), frac)
    if kind == "years":
        span = 9223372036 + rng.randint(-10 ** 6, 10 ** 6)  # i64::MAX nanoseconds in seconds
        return from_seconds(base + span, frac)
    if kind == "far":
        return from_seconds(base + rng.randint(10 ** 10, 10 ** 13), frac)
    if kind == "extreme":
        return rng.choice([CLOCK_MAX, (date_word(MIN_YEAR, 1), 0, 0), (date_word(MAX_YEAR, 365), 86399, 2 * NS - 1)])
    return random_clock(rng)


def f64_seconds(rng):
    special = [0.0, -0.0, 60.0, 59.999, 119.99, 600.0, 3600.0, 1e10, 1.2e21, math.inf, -math.inf, math.nan,
               -60.0, 5e-324, 2.2250738585072014e-308 * 60.0, 6e-309]
    return rng.choice(special) if rng.random() < 0.6 else rng.uniform(0, 1e5)


def make_case(rng, index):
    stored = random_clock(rng)
    context = make_context(rng, stored)
    store = "ring" if index % 3 else "tree"
    shape = None
    if store == "ring":
        n = rng.randint(1, 6)
    elif rng.random() < 0.5:
        shape = [rng.randint(1, 11)]
        n = shape[0]
    else:
        shape = [rng.randint(1, 3)]
        shape += [rng.randint(1, 4) for _ in range(shape[0] + 1)]
        n = sum(shape)
    keys = sorted(rng.sample(range(1, 1 << 20), n))
    sel = rng.randrange(n)
    lookup = keys[sel] if rng.random() > 0.04 else keys[sel] + 1 if keys[sel] + 1 not in keys else 0
    cap = n + rng.choice([0, 0, 1, 2]) if store == "ring" else 0
    head = rng.randrange(cap) if store == "ring" else 0
    w8 = rng.choice([0, 1, 100, MAX, rng.getrandbits(64)])
    w48 = rng.choice([0, 1, 99, 100, MAX, rng.getrandbits(64)])
    count = rng.choice([0, 0, 1, 2, 3, 10, MAX - 1, MAX, rng.randrange(1 << 20)])
    seconds = f64_seconds(rng)
    return {"store": store, "shape": shape, "keys": keys, "sel": sel, "lookup": lookup, "cap": cap, "head": head,
            "stored": stored, "context": context, "w8": w8, "w48": w48, "count": count,
            "seconds": struct.unpack("<Q", struct.pack("<d", seconds))[0]}


def targeted_pairs():
    """Clock pairs for two branches the seeded draw does not reach (review finding a202).

    year_end: stored clocks in the last 31 s of 262142-12-31. From 86,370 s the first candidate
    leaves the year range and 0x2d310ee selects the maximum clock; 86,369 s + 999,999,999 ns lands
    on it without overflowing. Contexts lie below, at and above the maximum clock (the last two are
    leap seconds after it), including the stored clock itself.
    leap_context: the first candidate falls at 86,340..86,399 s of day D-1 and the context at
    00:00:59 of day D inside a leap second, or at an earlier :59 leap second three days on. The
    context's seconds of day are below the candidate's, so 0x162a290 takes one second off the
    elapsed time; across the sweep this moves the rounded-up period count.
    """
    pairs = []
    end = date_word(MAX_YEAR, 365)
    stored = [(end, s, (0, 1, 500000000, 999999999)[s % 4]) for s in range(86369, DAY)]
    stored += [(end, 86369, 0), (end, 86369, 999999999), (end, 86370, 0), (end, 86399, NS), (end, 86399, 2 * NS - 1)]
    for clock in stored:
        for context in [(date_word(2024, 60), 43200, 0), (end, 86000, 0), clock, (end, 86399, 0),
                        (end, 86399, 999999998), CLOCK_MAX, (end, 86399, NS), (end, 86399, 2 * NS - 1)]:
            pairs.append(("year_end", clock, context))
    combos = [(0, 0), (500000000, 0), (0, 999999999)]  # (candidate nanoseconds, context nanoseconds - 1e9)
    for prev, following in [((2016, 366), (2017, 1)), ((2024, 59), (2024, 60)), ((-1, 365), (0, 1))]:
        p, n = date_word(*prev), date_word(*following)
        for first_s in range(86340, DAY):
            for h, g in combos:
                pairs.append(("leap_context", (p, first_s - 30, h), (n, 59, NS + g)))
        for g in (0, 500000000, 999999999):
            pairs.append(("leap_context", (p, 86339, NS + 500000000), (n, 59, NS + g)))
            pairs.append(("leap_context", (p, 86339, 250000000), (date_of(day_number(n) + 3), 3599, NS + g)))
    return pairs


def make_targeted(rng, index, stored, context):
    """Layout and words drawn as in make_case; the clocks are fixed and the key is present."""
    case = make_case(rng, index)
    case.update(stored=stored, context=context, lookup=case["keys"][case["sel"]])
    return case


def value_of(case, i):
    raw = bytearray((0x13 * (i + 1) + 5 * j) & 0xFF for j in range(VALUE))
    if i == case["sel"]:
        raw[8:16] = case["w8"].to_bytes(8, "little")
        raw[16:24] = case["seconds"].to_bytes(8, "little")
        raw[48:56] = case["w48"].to_bytes(8, "little")
        raw[64:72] = case["count"].to_bytes(8, "little")
        raw[72:84] = struct.pack("<III", *case["stored"])
    return bytes(raw)


def account_of(index):
    return bytes((0x41 + 3 * j + index) & 0xFF for j in range(20))


def spec(case, index, mut=frozenset()):
    if case["lookup"] != case["keys"][case["sel"]]:
        return "missing", None, None
    time = next_time(case["stored"], case["context"], mut)
    value, action, entry = advance(value_of(case, case["sel"]), case["lookup"], time, account_of(index))
    return action, value, entry


# ------------------------------------------------------------------ interpreter

def machine(image, patches=None, data=None):
    m = Machine(image, patches)
    for slot, target in HELPER_SLOTS.items():
        m.memory.statics[slot] = target
    for at, word in (data or {}).items():
        m.memory.statics[at] = word
    m.real = frozenset([SEARCH] + list(HELPER_SLOTS.values()))
    return m


def interpret(m, case, index):
    mem = m.memory
    mem.reset(USED)
    keys = case["keys"]
    addresses = []
    if case["store"] == "ring":
        for i, key in enumerate(keys):
            at = RING + ((case["head"] + i) % case["cap"]) * ENTRY
            mem.write(at, 8, key)
            mem.put_bytes(at + 8, value_of(case, i))
            addresses.append(at + 8)
        for k, word in enumerate((case["cap"], RING, case["head"], len(keys))):
            mem.write(DESC + 8 * k, 8, word)
    else:
        # Leaf root, or an internal root (0x540 bytes, edges at +0x4e0) over leaves, keys in order.
        shape, slots = case["shape"], []
        if len(shape) == 1:
            slots = [(TREE, j) for j in range(shape[0])]
        else:
            for c, size in enumerate(shape[1:]):
                leaf = TREE + 0x540 * (c + 1)
                mem.write(TREE + 0x4e0 + 8 * c, 8, leaf)
                mem.write(leaf + 0x4da, 2, size)
                mem.write(leaf + 0x4d8, 2, c)
                slots += [(leaf, j) for j in range(size)]
                if c < shape[0]:
                    slots.append((TREE, c))
        mem.write(TREE + 0x4da, 2, shape[0])
        for i, (node, j) in enumerate(slots):
            mem.write(node + 8 + 8 * j, 8, keys[i])
            mem.put_bytes(node + 0x60 + VALUE * j, value_of(case, i))
            addresses.append(node + 0x60 + VALUE * j)
        for k, word in enumerate((1 << 63, TREE, len(shape) > 1, len(keys))):
            mem.write(DESC + 8 * k, 8, word)
    mem.put_bytes(ARG2, account_of(index))
    mem.put_bytes(CTX + 0x60, struct.pack("<III", *case["context"]))
    calls = []

    def prep(mm):
        require(mm.regs[x.RSI] == ARG1 + 0x18 and mm.regs[x.RDX] == ARG2, "account helper arguments")

    def describe(mm):
        require(mm.regs[x.RDI] == mm.regs[x.RSP] + 8 + 0x40, "descriptor argument")
        mm.regs[x.RAX] = DESC

    def signal(mm):
        r = mm.regs
        require((r[x.RDI], r[x.RSI], r[x.RDX]) == (ARG1, ARG2, case["lookup"]), "signal arguments")
        calls.append(("signal", mem.read(r[x.RCX], 8)))

    def queue(mm):
        r = mm.regs
        require(r[x.RDI] == ARG1, "queue owner")
        calls.append(("queue", mem.bytes_at(r[x.RSI], 40)))

    m.calls = {PREP: prep, DESCRIBE: describe, SIGNAL: signal, QUEUE: queue}
    m.run(FN, {x.RDI: ARG1, x.RSI: ARG2, x.RDX: case["lookup"], x.RCX: CTX, x.R8: OUTV})
    for i, at in enumerate(addresses):
        if i != case["sel"] or not calls:
            require(mem.bytes_at(at, VALUE) == value_of(case, i), "unselected value changed")
    if not calls:
        return "missing", None, None
    require(len(calls) == 1, "one continuation call")
    kind, payload = calls[0]
    value = mem.bytes_at(addresses[case["sel"]], VALUE)
    if kind == "signal":
        require(payload == (1 << 63) + 2, "signal payload")
        return "signal", value, None
    return "queue", value, payload


# ------------------------------------------------------------------ driver

def static_checks(image):
    facts = {}
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    facts["fde"] = {hex(s): [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                    for s, e in FDE.items()}
    rel = image.relative()
    for slot, target in HELPER_SLOTS.items():
        require(rel.get(slot) == target, "slot %#x" % slot)
    facts["slots"] = {hex(s): hex(t) for s, t in HELPER_SLOTS.items()}
    for va, dest in CALLS:
        require(blob_at(image, va, 1) == b"\xe8", "call opcode %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    for va, slot in SLOT_CALLS:
        require(blob_at(image, va, 2) == b"\xff\x15", "slot call opcode %#x" % va)
        require(va + 6 + struct.unpack("<i", blob_at(image, va + 2, 4))[0] == slot, "slot call %#x" % va)
    facts["calls"] = {hex(v): hex(d) for v, d in CALLS + SLOT_CALLS}
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    facts["anchors"] = len(ANCHORS)
    for at, number in DATA.items():
        require(struct.unpack("<d", blob_at(image, at, 8))[0] == number, "constant %#x" % at)
    facts["constants"] = {hex(a): repr(n) for a, n in DATA.items()}
    require(struct.unpack("<III", blob_at(image, CLOCK_MAX_AT, 12)) == CLOCK_MAX, "maximum clock")
    require(CLOCK_MAX[0] == date_word(MAX_YEAR, 365), "maximum clock date word")
    facts["clock_max"] = [hex(w) for w in CLOCK_MAX]
    return facts


def hexclock(clock):
    return struct.pack("<III", *clock).hex()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=3072)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts = static_checks(image)
    rng = random.Random(args.seed)
    cases = [make_case(rng, i) for i in range(args.cases)]
    # Appended after the seeded draw, which stays unchanged; layouts come from seed + 1.
    targeted = targeted_pairs()
    trng = random.Random(args.seed + 1)
    cases += [make_targeted(trng, args.cases + j, stored, context) for j, (_, stored, context) in enumerate(targeted)]
    m = machine(image)
    native, lines, routes, kinds = [], [], {}, {}
    for i, case in enumerate(cases):
        got = interpret(m, case, i)
        want = spec(case, i)
        require(got == want, "case %d: native %s spec %s" % (i, got[0], want[0]))
        native.append(got)
        first = clock_add(case["stored"], 30, 0) or CLOCK_MAX
        adjusted = order(first) < order(case["context"])
        key = "%s/%s" % (got[0], "-" if got[0] == "missing" else "adjusted" if adjusted else "first")
        routes[key] = routes.get(key, 0) + 1
        if got[0] != "missing":
            time = struct.unpack("<III", got[1][72:84])
            kinds["maximum"] = kinds.get("maximum", 0) + (time == CLOCK_MAX)
            kinds["leap_stored"] = kinds.get("leap_stored", 0) + (case["stored"][2] >= NS)
            kinds["leap_context"] = kinds.get("leap_context", 0) + (case["context"][2] >= NS)
            kinds["saturated_nanoseconds"] = kinds.get("saturated_nanoseconds", 0) + (
                adjusted and math.ceil(max(seconds_since(case["context"], first), 0.0) / 30.0) * 30 * NS > I64)
            kinds["year_changed"] = kinds.get("year_changed", 0) + (time[0] >> 13 != case["stored"][0] >> 13)
            # 0x2d310ee: the first candidate leaves the year range and the maximum clock replaces it.
            kinds["first_overflow"] = kinds.get("first_overflow", 0) + (clock_add(case["stored"], 30, 0) is None)
            # 0x162a290 takes a second off: a leap-second context with fewer seconds of day.
            kinds["leap_context_below_first"] = kinds.get("leap_context_below_first", 0) + (
                adjusted and case["context"][1] < first[1] and case["context"][2] >= NS)
        lines.append("\t".join([
            case["store"], "%d/%d" % (case["cap"], case["head"]) if case["store"] == "ring" else
            "h%d:%s" % (len(case["shape"]) > 1, ",".join(map(str, case["shape"]))), ",".join("%x" % k for k in case["keys"]),
            str(case["sel"]), "%x" % case["lookup"], hexclock(case["stored"]), hexclock(case["context"]),
            "%x" % case["w8"], "%x" % case["seconds"], "%x" % case["w48"], "%x" % case["count"], got[0],
            "-" if got[1] is None else got[1][72:84].hex(), "-" if got[1] is None else got[1][64:72].hex(),
            "-" if got[2] is None else got[2].hex()]))
    rows = x.decode_range(image, FN, FDE[FN])
    gaps = []
    for row in rows:
        if row.va in m.seen:
            continue
        if gaps and gaps[-1][1] == row.va:
            gaps[-1][1] = row.next
        else:
            gaps.append([row.va, row.next])
    # Left: alignment padding, and the steps sanitizer paths for a negative, zero, subnormal or
    # nonfinite period product. For valid clocks the first candidate is never a leap second, so a
    # context after it is at least 1 ns later and the product is a positive multiple of 30.
    require(gaps == [[a, b] for a, b in UNREACHED], "uninterpreted ranges %s" % [[hex(a), hex(b)] for a, b in gaps])
    interpreted = {"instructions": [sum(r.va in m.seen for r in rows), len(rows)],
                   "bytes": [sum(r.size for r in rows if r.va in m.seen), sum(r.size for r in rows)],
                   "uninterpreted": [[hex(a), hex(b)] for a, b in gaps]}
    controls = {}
    for name, patch in PATCHES.items():
        pm = machine(image, patch)
        changed = errors = 0
        for i, case in enumerate(cases):
            try:
                changed += interpret(pm, case, i) != native[i]
            except (Exception, SystemExit):  # noqa: BLE001  a patch may break an invariant check
                errors += 1
        require(changed > 0, "patch %r changes no result" % name)
        controls["patch: " + name] = [changed, errors]
    for name, data in SUBSTITUTIONS.items():
        dm = machine(image, data=data)
        changed = sum(interpret(dm, case, i) != native[i] for i, case in enumerate(cases))
        require(changed > 0, "substitution %r changes nothing" % name)
        controls["data: " + name] = changed
    for mut in ("floor", "no_saturation", "unsigned_date", "period31", "leap_uncorrected", "first_keeps_stored"):
        changed = sum(spec(case, i, {mut}) != native[i] for i, case in enumerate(cases))
        require(changed > 0, "mutant %s changes nothing" % mut)
        controls["spec: " + mut] = changed
        if mut in ("leap_uncorrected", "first_keeps_stored"):
            # Review finding a202: the seeded draw alone left these two branches unchecked.
            seeded = sum(spec(case, i, {mut}) != native[i] for i, case in enumerate(cases[:args.cases]))
            controls["spec: " + mut + " (seeded cases only)"] = seeded
    header = ("# RE-004 #3908 vectors from machine replay of #115 0x2d30eb0 from its entry (see research/work-items/"
              "RE-004-node115-spot-quantity-time-replay).\n"
              "# Clocks are 12 little-endian bytes (date word, seconds, nanoseconds). Entry i holds pattern(i); the\n"
              "# selected entry (sel) carries +8, +16 (binary64 bits), +48, +64 and the stored clock at +72. The\n"
              "# account is bytes 0x41 + 3j + case index. time/count: selected +72 and +64 after the call.\n"
              "# Rows %d.. are targeted clock pairs (year_end, then leap_context) with layouts from seed %d.\n"
              % (args.cases, args.seed + 1) +
              "store\tlayout\tkeys\tsel\tlookup\tstored\tcontext\tw8\tseconds\tw48\tcount\troute\ttime\tcount_after\t"
              "entry\n")
    text = header + "\n".join(lines) + "\n"
    kinds_targeted = {}
    for kind, _, _ in targeted:
        kinds_targeted[kind] = kinds_targeted.get(kind, 0) + 1
    records = {"target": TARGET, "seed": args.seed, "static": facts,
               "replay": {"cases": len(cases), "seeded": args.cases, "targeted": kinds_targeted,
                          "routes": dict(sorted(routes.items())), "coverage": kinds,
                          "interpreted": interpreted, "controls": controls,
                          "vectors_sha256": hashlib.sha256(text.encode()).hexdigest()}}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(TSV.read_text() == text, "vectors differ from the committed file")
        require(RECORDS.read_text() == out, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        TSV.write_text(text)
        RECORDS.write_text(out)
    print(json.dumps(records["replay"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
