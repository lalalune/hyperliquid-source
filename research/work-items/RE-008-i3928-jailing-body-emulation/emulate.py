#!/usr/bin/env python3
"""Run the node #115 jailing body 0x3c3c260 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets
the body 0x3c3c260..0x3c3cfb1 with tools/x86_115.py. The binary is never
executed. Callees that only search, read or write the maps the body owns run
on their target bytes; the remaining callees are replaced by recording stubs
listed in REAL and STUBS below.

Arm 0 (manual unjail) runs with every map access on target bytes. Arm 1
(self-jail) and the tail of arm 2 (vote-to-jail: projection sort and
stake-weighted median) run on target bytes, with the vote tracker callees
stubbed so the test controls which projected rows reach the sort.

    python3 emulate.py            # re-derive vectors.tsv and compare it
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Machine, load_image  # noqa: E402

BODY = (0x3C3C260, 0x3C3CFB1)
VECTORS = HERE / "vectors.tsv"
HEADER = "arm\tcase\tinputs\tstatus\tpayload\tpost"
MIN = 1 << 63

# Callees executed on target bytes. Each start is checked against its exact FDE.
REAL = {
    0x455A9E0: "ring search, disabled validators (+0x1e8)",
    0x4552BA0: "ring search, jailed_until / last_manual_unjail rows",
    0x39006D0: "B-tree search, jailed_until (+0x1b0)",
    0x3CD6600: "L1Map::entry, last_manual_unjail (+0x1c8)",
    0x3F1A400: "occupied entry value",
    0x3F1A470: "occupied entry insert",
    0x3F19E60: "vacant entry insert",
    0x3F1A610: "inserted entry value",
    0x454B7C0: "VecDeque insert at index (vacant ring insert)",
    0x456F6B0: "VecDeque wrap_copy",
    0x39038F0: "BTreeSet remove, jailed validators (+0x180)",
    0x35BAC20: "B-tree remove_kv_tracking",
    0x359FF90: "B-tree leaf remove_leaf_kv",
    0x3D66200: "cooldown deadline (slot 0x64e7e88)",
    0x15ED960: "f64 seconds to Duration (slot 0x64e0f70)",
    0x162A9A0: "NaiveTime::overflowing_add_signed",
    0x16290D0: "NaiveDate::add_days",
    0x4375F50: "insertion sort of (Time, u64) rows, 2..=20 rows",
}
STUBS = {
    0x46F3FC0: "exempt validator keys for a chain (slot 0x64e5be8): returns an empty descriptor",
    0x451D7F0: "resolve exempt keys to a signer BTreeSet: writes the fixture's set",
    0x392EA10: "drop of that set: no-op",
    0x3C35A10: "jail_validator: records (chain, validator, Option<Time>)",
    0x3BE6F50: "rounds lookup used by arm 2: returns a non-null pair",
    0x37C8560: "B-tree iterator step over +0xd0 records (record_tree case only)",
    0x4224B30: "weight builder (slot 0x64e8d08): writes an empty 32-byte record",
    0x368FA30: "vote tracker insert: returns a non-sentinel word",
    0x3D05970: "drop of the insert result: no-op",
    0x3676A30: "take votes for target: returns a non-sentinel map",
    0x3D6F520: "project votes to (Option<Time>, u64) rows: writes the fixture's rows",
    0x392CC20: "drop: no-op",
    "memcmp": "GLOB_DAT 0x64dfb50, Python memcmp",
    "memmove": "GLOB_DAT 0x64df568 and memcpy 0x64df508, Python copy",
    "dealloc": "0x635de30 via 0x64df4a0, no-op",
}

FAKE_MEMCMP, FAKE_MEMMOVE = 0x7E000000, 0x7E000010


def addr(b: int) -> bytes:
    return bytes([b]) * 20


# chrono 0.4.38 packed dates (year << 13 | ordinal << 4 | flags), as in
# RE-008-node115-cooldown-deadline-execution. Fixtures and the Rust model use days from CE.

def days_before(year):
    y = year - 1
    return y * 365 + y // 4 - y // 100 + y // 400


def is_leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def flags(year):
    weekday = (days_before(year) - 1) % 7
    return (0 if is_leap(year) else 1) << 3 | (weekday or 7)


def encode(days):
    year = (days - 1) * 400 // 146_097 + 1
    while days_before(year) >= days:
        year -= 1
    while days_before(year + 1) < days:
        year += 1
    return (year << 13 | (days - days_before(year)) << 4 | flags(year)) & 0xFFFFFFFF


def decode_date(word):
    value = word - (1 << 32) if word & 0x80000000 else word
    year, ordinal = value >> 13, value >> 4 & 0x1FF
    assert value & 0xF == flags(year) and 1 <= ordinal <= 365 + is_leap(year), "date %#x" % word
    return days_before(year) + ordinal


def time_bytes(t) -> bytes:
    return struct.pack("<III", encode(t[0]), t[1], t[2])


def read_time(raw):
    d, s, n = struct.unpack("<III", raw[:12])
    return (decode_date(d), s, n)


def time_key(t):
    return (t[0], t[1], t[2])


class Bump:
    def __init__(self, base=HEAP_BASE + 0x1000):
        self.ptr = base

    def __call__(self, size, align=16):
        self.ptr = (self.ptr + align - 1) & ~(align - 1)
        out = self.ptr
        self.ptr += size
        return out


def memcmp(m):
    a = m.memory.bytes_at(m.regs[RDI], m.regs[RDX])
    b = m.memory.bytes_at(m.regs[RSI], m.regs[RDX])
    r = 0
    for x, y in zip(a, b):
        if x != y:
            r = x - y
            break
    m.regs[RAX] = r & 0xFFFFFFFFFFFFFFFF


def memmove(m):
    m.memory.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
    m.regs[RAX] = m.regs[RDI]


SEEN = set()


def machine(image, patches):
    m = Machine(image, patches=patches)
    if not patches:
        m.seen = SEEN
    m.memory.statics.update(image.relative())
    m.memory.statics[0x64F01D8] = 0          # OnceLock already initialised
    m.memory.statics[0x64DFB50] = FAKE_MEMCMP
    m.slots[FAKE_MEMCMP] = memcmp
    m.memory.statics[0x64DF568] = m.memory.statics[0x64DF508] = FAKE_MEMMOVE
    m.slots[FAKE_MEMMOVE] = memmove
    m.slots[0x635DE30] = lambda mach: None
    m.real = frozenset(REAL)
    return m


def ring(m, alloc, rows, stride, cap, head=0):
    """L1Map small form: (cap, buf, head, len) over a sorted ring of `stride`-byte rows."""
    buf = alloc(cap * stride)
    for i, row in enumerate(rows):
        m.memory.put_bytes(buf + ((head + i) % cap) * stride, row.ljust(stride, b"\0"))
    return struct.pack("<QQQQ", cap, buf, head, len(rows))


def set_leaf(m, alloc, keys):
    """BTreeSet<[u8; 20]> leaf: keys at +0x8, len u16 at +0xe6 (0x3c3cb56)."""
    node = alloc(0xE8)
    m.memory.put_bytes(node, bytes(0xE8))
    for i, k in enumerate(sorted(keys)):
        m.memory.put_bytes(node + 8 + 20 * i, k)
    m.memory.write(node + 0xE6, 2, len(keys))
    return node


def disabled_leaf(m, alloc, keys):
    """BTreeMap<[u8; 20], 32-B value> leaf: keys at +0x168, len u16 at +0x246 (0x3c3ca7e)."""
    node = alloc(0x248)
    m.memory.put_bytes(node, bytes(0x248))
    for i, k in enumerate(sorted(keys)):
        m.memory.put_bytes(node + 0x168 + 20 * i, k)
    m.memory.write(node + 0x246, 2, len(keys))
    return node


def time_leaf(m, alloc, rows):
    """BTreeMap<[u8; 20], Time> leaf: keys +0x8, values +0xe4, len u16 +0x16a (0x39006d0)."""
    node = alloc(0x170)
    m.memory.put_bytes(node, bytes(0x170))
    for i, (k, t) in enumerate(sorted(rows)):
        m.memory.put_bytes(node + 8 + 20 * i, k)
        m.memory.put_bytes(node + 0xE4 + 12 * i, time_bytes(t))
    m.memory.write(node + 0x16A, 2, len(rows))
    return node


def read_set_leaf(m, node):
    n = m.memory.read(node + 0xE6, 2)
    return [m.memory.bytes_at(node + 8 + 20 * i, 20) for i in range(n)]


def read_ring(m, header, stride):
    cap, buf, head, n = struct.unpack("<QQQQ", m.memory.bytes_at(header, 32))
    return [m.memory.bytes_at(buf + ((head + i) % cap) * stride, stride) for i in range(n)]


# ---------------------------------------------------------------- Python mirror

def add_secs(t, secs):
    total = t[1] + secs
    days = t[0] + total // 86_400
    if days > 0x7FFFFFFF:
        return (0x7FFFFFFF, 86_399, 999_999_999)
    return (days, total % 86_400, t[2])


def deadline(t, seconds=300):
    nanos = seconds * 1_000_000_000 + t[2]
    if t[2] >= 1_000_000_000:
        if nanos < 2_000_000_000:
            return (t[0], t[1], nanos)
        nanos -= 1_000_000_000
    end = add_secs(t, nanos // 1_000_000_000)
    if end[0] > 95_745_399:
        return (95_745_399, 86_399, 999_999_999)
    return (end[0], end[1], nanos % 1_000_000_000)


def model_unjail(c):
    s = c["signer"]
    jailed = set(c["jailed"])
    hist = dict(c["hist"])
    if s in c["disabled"]:
        return 0x99, None, jailed, hist
    if s not in jailed:
        return 0x1A2, None, jailed, hist
    if s not in c["exempt"]:
        until = dict(c["until"]).get(s)
        if until is not None and time_key(until) > time_key(c["now"]):
            return 0xA0, until, jailed, hist
        last = hist.get(s)
        if last is not None and time_key(deadline(last)) > time_key(c["now"]):
            return 0x9F, None, jailed, hist
        hist[s] = c["now"]
    jailed.discard(s)
    return 0x1A2, None, jailed, hist


def model_median(rows):
    """0x3c3c8bc..0x3c3c938 over rows sorted by (Time, weight); None stops."""
    if any(t is None for t, _ in rows):
        # A None row sorts first: the walk stops on it.
        pass
    order = sorted(rows, key=lambda r: ((0,) if r[0] is None else (1,) + time_key(r[0]), r[1]))
    total = 0
    for _, w in order:
        total = min(total + w, (1 << 64) - 1)
    cum = 0
    for t, w in order:
        if t is None:
            return None
        cum = min(cum + w, (1 << 64) - 1)
        if cum >= 1 << 63 or 2 * cum >= total:
            return t
    return None


# ---------------------------------------------------------------- arm 0

S, OTHER, LOW, HIGH = addr(0x55), addr(0x33), addr(0x11), addr(0x99)
NOW = (738_000, 43_200, 500)   # days from CE: 2021-07-23T12:00:00.0000005


def unjail_cases():
    base = dict(signer=S, now=NOW, disabled=[], disabled_tree=False, jailed=[LOW, S, HIGH],
                exempt=[], until=[], until_tree=False, hist=[], hist_head=0)
    out = []

    def case(name, **kw):
        c = dict(base)
        c.update(kw)
        out.append((name, c))

    case("not_jailed_ok", jailed=[LOW, HIGH])
    case("not_jailed_empty_set", jailed=[])
    case("disabled_ring_hit", disabled=[LOW, S])
    case("disabled_ring_miss", disabled=[LOW, HIGH])
    case("disabled_tree_hit", disabled=[S, HIGH], disabled_tree=True)
    case("disabled_tree_miss", disabled=[LOW, HIGH], disabled_tree=True)
    case("disabled_and_not_jailed", disabled=[S], jailed=[LOW])
    case("first_unjail_records_now")
    case("first_unjail_only_member", jailed=[S])
    case("exempt_skips_until_and_cooldown", exempt=[S],
         until=[(S, (NOW[0] + 5, 0, 0))], hist=[(S, NOW)])
    case("exempt_other_signer", exempt=[OTHER], until=[(S, (NOW[0] + 5, 0, 0))])
    for tree in (False, True):
        tag = "tree" if tree else "ring"
        case(f"until_{tag}_later_day", until=[(LOW, (700_000, 0, 0)), (S, (NOW[0] + 1, 0, 0))], until_tree=tree)
        case(f"until_{tag}_later_sec", until=[(S, (NOW[0], NOW[1] + 1, 0))], until_tree=tree)
        case(f"until_{tag}_later_nano", until=[(S, (NOW[0], NOW[1], NOW[2] + 1))], until_tree=tree)
        case(f"until_{tag}_equal", until=[(S, NOW)], until_tree=tree)
        case(f"until_{tag}_earlier_day", until=[(S, (NOW[0] - 1, 86_399, 999_999_999))], until_tree=tree)
        case(f"until_{tag}_earlier_nano", until=[(S, (NOW[0], NOW[1], NOW[2] - 1))], until_tree=tree)
        case(f"until_{tag}_negative_year", until=[(S, (-5, 86_399, 0))], until_tree=tree)
        case(f"until_{tag}_other_key", until=[(OTHER, (NOW[0] + 9, 0, 0))], until_tree=tree)
    # Cooldown: last + 300 s against now.
    for name, last in [
        ("cooldown_last_299s", (NOW[0], NOW[1] - 299, NOW[2])),
        ("cooldown_last_300s_minus_1ns", (NOW[0], NOW[1] - 300, NOW[2] + 1)),
        ("cooldown_last_300s_exact", (NOW[0], NOW[1] - 300, NOW[2])),
        ("cooldown_last_301s", (NOW[0], NOW[1] - 301, NOW[2])),
        ("cooldown_last_previous_day", (NOW[0] - 1, 86_399, 0)),
        ("cooldown_last_future", (NOW[0] + 1, 0, 0)),
        ("cooldown_leap_nanos", (NOW[0], NOW[1] - 300, 1_500_000_000)),
        ("cooldown_leap_nanos_299s", (NOW[0], NOW[1] - 299, 1_500_000_000)),
    ]:
        case(name, hist=[(LOW, (700_000, 0, 0)), (S, last), (HIGH, (700_001, 0, 0))])
    case("cooldown_wrapped_ring_hit", hist=[(LOW, (700_000, 0, 0)), (S, (NOW[0], NOW[1] - 10, 0)), (HIGH, (700_001, 0, 0))],
         hist_head=3)
    case("cooldown_wrapped_ring_ok", hist=[(LOW, (700_000, 0, 0)), (S, (NOW[0] - 2, 0, 0)), (HIGH, (700_001, 0, 0))],
         hist_head=3)
    case("vacant_insert_middle", hist=[(LOW, (700_000, 2, 3)), (HIGH, (700_004, 5, 6))])
    case("vacant_insert_wrapped", hist=[(LOW, (700_000, 2, 3)), (HIGH, (700_004, 5, 6))], hist_head=3)
    case("until_past_then_cooldown", until=[(S, (NOW[0] - 1, 0, 0))], hist=[(S, (NOW[0], NOW[1] - 1, 0))])
    case("until_future_beats_cooldown", until=[(S, (NOW[0] + 1, 0, 0))], hist=[(S, (NOW[0], NOW[1] - 1, 0))])
    case("now_year_zero", now=(1, 0, 0), until=[(S, (1, 0, 0))], hist=[(S, (0, 86_100, 0))])
    case("now_negative_year", now=(-3, 10, 0), hist=[(S, (-4, 86_399, 0))])
    return out


def run_unjail(image, patches=None):
    rows = []
    for name, c in unjail_cases():
        m = machine(image, patches)
        alloc = Bump()
        st = alloc(0x300)
        m.memory.put_bytes(st, bytes(0x300))
        # +0x1e8 disabled validators (L1Map<[u8; 20], 32-B value>, 0x38-B ring rows per 0x455aa70)
        if c["disabled_tree"]:
            root = disabled_leaf(m, alloc, c["disabled"])
            m.memory.put_bytes(st + 0x1E8, struct.pack("<QQQQ", MIN, root, 0, len(c["disabled"])))
        else:
            m.memory.put_bytes(st + 0x1E8, ring(m, alloc, sorted(c["disabled"]), 0x38, 4))
        # +0x180 jailed validators (BTreeSet<[u8; 20]>)
        jroot = set_leaf(m, alloc, c["jailed"]) if c["jailed"] else 0
        m.memory.put_bytes(st + 0x180, struct.pack("<QQQ", jroot, 0, len(c["jailed"])))
        # +0x1a8 jailed_until (L1Map<[u8; 20], Time>, 32-B rows)
        until = sorted(c["until"])
        if c["until_tree"]:
            root = time_leaf(m, alloc, until)
            m.memory.put_bytes(st + 0x1A8, struct.pack("<QQQQ", MIN, root, 0, len(until)))
        else:
            m.memory.put_bytes(st + 0x1A8, ring(m, alloc, [k + time_bytes(t) for k, t in until], 0x20, 4))
        # +0x1c8 last_manual_unjail (same layout); spare capacity so a vacant insert does not grow
        hist = sorted(c["hist"])
        m.memory.put_bytes(st + 0x1C8, ring(m, alloc, [k + time_bytes(t) for k, t in hist], 0x20, 5,
                                            head=c["hist_head"]))
        exempt_root = set_leaf(m, alloc, c["exempt"]) if c["exempt"] else 0
        desc = alloc(0x20)
        m.memory.put_bytes(desc, bytes(0x20))
        m.slots[0x46F3FC0] = lambda mach, d=desc: mach.regs.__setitem__(RAX, d)

        def resolve(mach, r=exempt_root, n=len(c["exempt"])):
            mach.memory.put_bytes(mach.regs[RDI], struct.pack("<QQQ", r, 0, n))
        m.calls[0x451D7F0] = resolve
        m.calls[0x392EA10] = lambda mach: None
        out = alloc(0x20)
        m.memory.put_bytes(out, bytes(0x20))
        now = alloc(16)
        m.memory.put_bytes(now, time_bytes(c["now"]))
        sig = alloc(32)
        m.memory.put_bytes(sig, c["signer"])
        act = alloc(0x30)
        m.memory.put_bytes(act, bytes(0x30))       # tag 0: manual unjail
        m.run(BODY[0], {RDI: out, RSI: st, RDX: 4, RCX: now, R8: sig, R9: act})
        status = m.memory.read(out, 2)
        payload = read_time(m.memory.bytes_at(out + 4, 12)) if status == 0xA0 else None
        jailed_after = set(read_set_leaf(m, jroot)) if jroot else set()
        hist_after = {r[:20]: read_time(r[20:32]) for r in read_ring(m, st + 0x1C8, 0x20)}
        # ring must stay sorted
        keys = [k for k in (r[:20] for r in read_ring(m, st + 0x1C8, 0x20))]
        assert keys == sorted(keys), f"{name}: last_manual_unjail ring unsorted"
        e_status, e_payload, e_jailed, e_hist = model_unjail(c)
        got = (status, payload, jailed_after, hist_after)
        want = (e_status, e_payload, e_jailed, e_hist)
        assert got == want, f"unjail {name}: target {got} != model {want}"
        rows.append(("unjail", name, fmt_unjail_inputs(c), f"{status:#x}", fmt_time(payload),
                     fmt_post(jailed_after, hist_after)))
    return rows


def fmt_time(t):
    return "-" if t is None else f"{t[0]},{t[1]},{t[2]}"


def fmt_addrs(xs):
    return "+".join(f"{x[0]:02x}" for x in sorted(xs)) or "-"


def fmt_rows(rows):
    return "+".join(f"{k[0]:02x}@{fmt_time(t)}" for k, t in sorted(rows)) or "-"


def fmt_unjail_inputs(c):
    return ";".join([
        f"signer={c['signer'][0]:02x}", f"now={fmt_time(c['now'])}",
        f"disabled={fmt_addrs(c['disabled'])}{'/tree' if c['disabled_tree'] else ''}",
        f"jailed={fmt_addrs(c['jailed'])}", f"exempt={fmt_addrs(c['exempt'])}",
        f"until={fmt_rows(c['until'])}{'/tree' if c['until_tree'] else ''}",
        f"last={fmt_rows(c['hist'])}",
    ])


def fmt_post(jailed, hist):
    return f"jailed={fmt_addrs(jailed)};last={fmt_rows(hist.items())}"


# ---------------------------------------------------------------- arm 1

def run_self_jail(image, patches=None):
    rows = []
    for name, chain in [("chain_0", 0), ("chain_3", 3), ("chain_4", 4)]:
        m = machine(image, patches)
        alloc = Bump()
        st = alloc(0x300)
        calls = []

        def jail(mach):
            tag = mach.memory.read(mach.regs[RCX], 4)
            calls.append((mach.regs[RDI], mach.regs[RSI] & 0xFF, mach.memory.bytes_at(mach.regs[RDX], 20), tag))
        m.calls[0x3C35A10] = jail
        out, now, sig, act = alloc(0x20), alloc(16), alloc(32), alloc(0x30)
        m.memory.put_bytes(out, bytes(0x20))
        m.memory.put_bytes(now, time_bytes(NOW))
        m.memory.put_bytes(sig, S)
        m.memory.put_bytes(act, b"\x01" + bytes(0x2F))
        m.run(BODY[0], {RDI: out, RSI: st, RDX: chain, RCX: now, R8: sig, R9: act})
        status = m.memory.read(out, 2)
        assert status == 0x1A2 and calls == [(st, chain, S, 0)], f"self_jail {name}: {status:#x} {calls}"
        rows.append(("self_jail", name, f"signer=55;chain={chain}", f"{status:#x}", "-",
                     f"jail_validator(state,chain={chain},validator=55,until=None)"))
    return rows


# ---------------------------------------------------------------- arm 2 tail

def median_cases():
    t = lambda d, s=0, n=0: (d, s, n)  # noqa: E731
    return [
        ("single", [(t(10), 5)]),
        ("two_equal_weights", [(t(10), 5), (t(20), 5)]),
        ("two_heavier_late", [(t(10), 4), (t(20), 6)]),
        ("two_heavier_early", [(t(20), 4), (t(10), 6)]),
        ("exact_half_takes_first", [(t(10), 50), (t(20), 30), (t(30), 20)]),
        ("just_below_half", [(t(10), 49), (t(20), 31), (t(30), 20)]),
        ("unsorted_input", [(t(30), 1), (t(10), 1), (t(20), 1), (t(40), 1), (t(5), 1)]),
        ("tie_times_unsigned_weight", [(t(10), MIN), (t(10), 1), (t(10), (1 << 64) - 1), (t(11), 0), (t(9), 1)]),
        ("zero_weights", [(t(10), 0), (t(20), 0)]),
        ("saturating_total", [(t(10), (1 << 64) - 2), (t(20), 5), (t(30), 7)]),
        ("cum_sign_bit", [(t(10), MIN - 1), (t(20), 1), (t(30), (1 << 64) - 1)]),
        ("none_row_stops", [(None, 3), (t(10), 100)]),
        ("none_row_last_input", [(t(10), 100), (None, 3)]),
        ("none_with_negative_year", [(t(-2), 5), (None, 1)]),
        ("negative_year", [(t(-2, 5, 0), 3), (t(-2, 4, 9), 3), (t(1), 1)]),
        ("secs_and_nanos_order", [(t(7, 1, 2), 2), (t(7, 1, 1), 2), (t(7, 0, 999_999_999), 1)]),
        ("twenty_rows", [(t(100 - i), i + 1) for i in range(20)]),
    ]


def run_median(image, patches=None):
    return [r for r in run_vote(image, patches, [(n, v, "record", None) for n, v in median_cases()])]


def run_vote_gates(image, patches=None):
    rows = [(f"vote_gate", "%s" % n, v, rec, ex) for n, v, rec, ex in [
        ("target_without_record_ring", [(None, 1)], "other", None),
        ("target_without_record_disabled_ring_hit", [(None, 1)], "other", "disabled_ring"),
        ("target_without_record_disabled_tree_hit", [(None, 1)], "other", "disabled_tree"),
        ("target_without_record_disabled_tree_miss", [(None, 1)], "other", "disabled_tree_miss"),
        ("exempt_target", [((10, 0, 0), 5)], "record", "exempt"),
        ("exempt_other", [((10, 0, 0), 5)], "record", "exempt_other"),
        ("record_tree_form", [((10, 0, 0), 5)], "record_tree", None),
    ]]
    return run_vote(image, patches, [(n, v, rec, ex) for _, n, v, rec, ex in rows], arm="vote_gate")


def run_vote(image, patches, cases, arm="median"):
    rows = []
    for name, vote_rows, record, extra in cases:
        m = machine(image, patches)
        alloc = Bump()
        st = alloc(0x300)
        m.memory.put_bytes(st, bytes(0x300))
        target = addr(0x77)
        # +0xd0 validator records: one 0x70-byte row whose signer (+0x18+0x3c) is the target
        rec = bytearray(0x70)
        rec[0:20] = addr(0x70)
        rec[0x54:0x68] = addr(0x66) if record == "other" else target
        if record == "record_tree":
            # B-tree form of +0xd0 (cap word i64::MIN): the body walks it with 0x37c8560.
            m.memory.put_bytes(st + 0xD0, struct.pack("<QQQQ", MIN, 1, 0, 1))
            it = [bytes(rec)]

            def step(mach, it=it, ptr=alloc(0x70)):
                if it:
                    mach.memory.put_bytes(ptr, it.pop())
                    mach.regs[RAX] = ptr
                    mach.keep_rdx = True
                    mach.regs[RDX] = ptr + 0x18
                else:
                    mach.regs[RAX] = 0
            m.calls[0x37C8560] = step
        else:
            m.memory.put_bytes(st + 0xD0, ring(m, alloc, [bytes(rec)], 0x70, 4))
        if extra == "disabled_ring":
            m.memory.put_bytes(st + 0x1E8, ring(m, alloc, [target], 0x38, 4))
        elif extra in ("disabled_tree", "disabled_tree_miss"):
            keys = [target] if extra == "disabled_tree" else [addr(0x66)]
            root = disabled_leaf(m, alloc, keys)
            m.memory.put_bytes(st + 0x1E8, struct.pack("<QQQQ", MIN, root, 0, 1))
        else:
            m.memory.put_bytes(st + 0x1E8, ring(m, alloc, [], 0x38, 4))
        exempt = {"exempt": [target], "exempt_other": [addr(0x66)]}.get(extra, [])
        exempt_root = set_leaf(m, alloc, exempt) if exempt else 0
        inserted = []
        pair = alloc(16)
        m.calls[0x3BE6F50] = lambda mach, p=pair: (mach.regs.__setitem__(RAX, p),
                                                  mach.__setattr__("keep_rdx", True),
                                                  mach.regs.__setitem__(RDX, p))
        m.slots[0x4224B30] = lambda mach: mach.memory.put_bytes(mach.regs[RDI], bytes(32))
        desc = alloc(0x20)
        m.memory.put_bytes(desc, bytes(0x20))
        m.slots[0x46F3FC0] = lambda mach, d=desc: mach.regs.__setitem__(RAX, d)
        m.calls[0x451D7F0] = lambda mach, r=exempt_root, n=len(exempt): mach.memory.put_bytes(
            mach.regs[RDI], struct.pack("<QQQ", r, 0, n))
        m.calls[0x392EA10] = lambda mach: None

        def insert(mach):
            inserted.append((mach.memory.bytes_at(mach.regs[RDX], 20), mach.memory.bytes_at(mach.regs[RCX], 21),
                             read_time(mach.memory.bytes_at(mach.regs[R8], 12))))
            mach.memory.write(mach.regs[RDI], 8, 0)
        m.calls[0x368FA30] = insert
        m.calls[0x3D05970] = lambda mach: None
        m.calls[0x3676A30] = lambda mach: mach.memory.write(mach.regs[RDI], 8, MIN)
        buf = alloc(24 * max(len(vote_rows), 1))
        for i, (tm, w) in enumerate(vote_rows):
            raw = bytes(16) if tm is None else time_bytes(tm) + bytes(4)
            m.memory.put_bytes(buf + 24 * i, raw + struct.pack("<Q", w))

        def project(mach, b=buf, n=len(vote_rows)):
            mach.memory.put_bytes(mach.regs[RDI], struct.pack("<QQQ", n, b, n))
        m.calls[0x3D6F520] = project
        m.calls[0x392CC20] = lambda mach: None
        jailed = []

        def jail(mach):
            tag = mach.memory.read(mach.regs[RCX], 4)
            t = read_time(mach.memory.bytes_at(mach.regs[RCX], 12)) if tag else None
            jailed.append((mach.memory.bytes_at(mach.regs[RDX], 20), t))
        m.calls[0x3C35A10] = jail
        out, now, sig, act = alloc(0x20), alloc(16), alloc(32), alloc(0x30)
        m.memory.put_bytes(out, bytes(0x20))
        m.memory.put_bytes(now, time_bytes(NOW))
        m.memory.put_bytes(sig, S)
        m.memory.put_bytes(act, b"\x02" + target + bytes(3) + time_bytes((738_000, 0, 0)) + bytes(0x0C))
        m.run(BODY[0], {RDI: out, RSI: st, RDX: 4, RCX: now, R8: sig, R9: act})
        status = m.memory.read(out, 2)
        assert status == 0x1A2, f"{arm} {name}: status {status:#x}"
        gated = record == "other" or extra == "exempt"
        if arm == "vote_gate":
            assert bool(inserted) != gated, f"{arm} {name}: vote inserted={bool(inserted)}"
            if inserted:
                # (target, Some(voter) tag 1 + voter, proposed time) reach the tracker insert
                assert inserted[0] == (target, b"\x01" + S, (738_000, 0, 0)), f"{arm} {name}: {inserted}"
            rows.append((arm, name, f"record={record};extra={extra or '-'};voter=55;target=77",
                         f"{status:#x}", "-", "vote" if inserted else "no_vote"))
            continue
        want = model_median(vote_rows)
        got = jailed[0][1] if jailed else None
        assert (not jailed) or jailed[0][0] == target, f"median {name}: wrong target"
        assert got == want and bool(jailed) == (want is not None), f"median {name}: target {jailed} model {want}"
        rows.append(("median", name, "+".join(f"{'none' if t is None else fmt_time(t)}*{w}" for t, w in vote_rows),
                     f"{status:#x}", fmt_time(got), "jail" if jailed else "none"))
    return rows


def run_all(image, patches=None):
    return (run_unjail(image, patches) + run_self_jail(image, patches) + run_median(image, patches)
            + run_vote_gates(image, patches))


CONTROLS = [
    # (name, va, byte, runner)
    ("unjail_until_cmp_setg_to_setl", 0x3C3CDBA, 0x9C, run_unjail),
    ("unjail_cooldown_ja_to_jae", 0x3C3CE86, 0x73, run_unjail),
    ("unjail_disabled_status_0x99_to_0x98", 0x3C3CBF8, 0x98, run_unjail),
    ("unjail_until_status_0xa0_to_0xa1", 0x3C3CEAC, 0xA1, run_unjail),
    ("median_double_cum_jb_to_jbe", 0x3C3C936, 0x76, run_median),
    ("self_jail_none_tag_to_1", 0x3C3C2A3, 0x01, run_self_jail),
    ("vote_exempt_hit_je_to_jne", 0x3C3C6D5, 0x85, run_vote_gates),
]


def run_controls(image):
    caught = []
    for name, va, byte, runner in CONTROLS:
        orig = image.blob[image.offset(va)]
        assert orig != byte, f"{name}: patch equals original byte {orig:#x}"
        try:
            runner(image, patches={va: byte})
        except (AssertionError, x86_115.Halt):
            caught.append(name)
            continue
        raise SystemExit(f"control {name} not detected")
    return caught


def check_extents(image):
    for va in list(REAL) + [BODY[0]]:
        s, _ = image.exact_fde(va)
        assert s == va, f"{va:#x} is not an FDE start"
    s, e = image.exact_fde(BODY[0])
    assert (s, e) == BODY, (hex(s), hex(e))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA256)
    check_extents(image)
    rows = run_all(image)
    text = "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("vectors.tsv differs from the #115 emulation")
    missing = sorted(hex(va) for va in REAL if va not in SEEN)
    assert not missing, f"listed as run on target bytes but never entered: {missing}"
    body = [row.va for row in x86_115.decode_range(image, *BODY)]
    hit = sum(1 for va in body if va in SEEN)
    caught = run_controls(image)
    counts = {}
    for r in rows:
        counts[r[0]] = counts.get(r[0], 0) + 1
    print(f"OK: {len(rows)} #115 vectors through 0x3c3c260 match the model {counts}; "
          f"{len(caught)}/{len(CONTROLS)} byte-patch controls detected; {len(REAL)} callees entered on target bytes; "
          f"body instructions executed {hit}/{len(body)}")


if __name__ == "__main__":
    main()
