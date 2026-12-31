#!/usr/bin/env python3
"""RE-009 #3923: dispatcher case 0 rechecks the Bridge2 deposit votes and credits what it decides.

Static only: tools/x86_115.py interprets the pinned #115 bytes; the binary is never run. Standard library only.

Each scenario builds one exchange image `S` whose Bridge2 is at `S+0xba0` (the address the deposit handlers
0x5869820 / 0x283cc50 pass to the vote step), the member set at `S+0xdb8` and the validator history at
`S+0x3f08`. Votes go through the target bytes of the merged deposit-vote packet's harness
(RE-011-node115-bridge-deposit-votes/verify.py, imported and pinned by SHA-256): 0x36ca5b0, 0x44d6400 and,
when a vote decides, 0x44d6680. A "set" step then changes the member fraction the way #115 does:

  layout B: the threshold setter 0x54cf1b0 (S, selector 0, xmm0, xmm1) -> dispatcher 0x54cae80 ->
            0x36879a0 -> 0x3d5e200 -> 0x54ee070 for every decided deposit
  layout C: the setter 0x54cf3c0 -> dispatcher 0x54ca6b0 -> 0x36879a0 -> 0x3d5e200 -> 0x54ee690, with
            Bridge2 at S+0x1710, members S+0x1928, history S+0x4a78
  layout A: the pair written at S+0xbf0, then dispatcher 0x2beecd0 (S, 0) -> 0x36879a0 -> 0x3d5e200
            -> 0x2c00e90 (no setter of this layout is known)

All of that runs from target bytes, including the shared stake check 0x36c7f70 and the finish 0x44d6680.
Python serves allocation, memcpy/memcmp, the error-record log/drop and the overflow report (as the imported
harness does) and, inside the credit, the user-table hash/find/entry, the activation (0x54ef2c0 / 0x2c01570),
the balance credit 0x4472ea0, the event writer slot 0x64e6ad0 and, for layout A, the user totals 0x2a8a8e0;
these record their arguments. The DEX and spot presence searches run from target bytes over one-row tables.

The native state is read back after each step and compared with a Python model; oracle.tsv keeps every step
for src/bridge/tests/deposit_recheck_emulated.rs.

    python3 -B research/work-items/RE-009-i3923-deposit-recheck-credit-115/verify.py [--write]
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

VOTES = ROOT / "research/work-items/RE-011-node115-bridge-deposit-votes/verify.py"
VOTES_SHA256 = "878b9abac43c88aafe2eeec5bac8d70470f3b149c9b012ef2ec456674fee9d18"


def load_votes():
    data = VOTES.read_bytes()
    if hashlib.sha256(data).hexdigest() != VOTES_SHA256:
        raise SystemExit("deposit-vote packet verify.py digest changed: %s" % hashlib.sha256(data).hexdigest())
    spec = importlib.util.spec_from_file_location("deposit_votes115", VOTES)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V = load_votes()

S, S_SIZE = x.HEAP_BASE + 0x9000, 0x4C00
DEXES, TABLES, ROWS = x.HEAP_BASE + 0xE000, x.HEAP_BASE + 0xE600, x.HEAP_BASE + 0xEA00
SCAN, MAP, FINISH, STAKE = 0x36879A0, 0x3D5E200, 0x44D6680, 0x36C7F70
TOTAL = 1000
DEBUG = bool(__import__("os").environ.get("DEBUG115"))
I64_MAX, U64 = (1 << 63) - 1, (1 << 64) - 1
USER, OTHER = 0x42, 0x41
# The three exchange layouts. Offsets are from S. `table`/`base` are the user table the credit searches
# (entry tag word / table base, observed in the Entry it builds); `dex` is the DEX Vec header.
LAYOUTS = {
    "B": dict(setter=0x54CF1B0, dispatch=0x54CAE80, credit=0x54EE070, bridge=0xBA0, members=0xDB8,
              history=0x3F08, dex=0x7C0, table=0x980, base=0x968, hash=0x4EF4560, find=0x4EFF000,
              entry=0x582C250, activate=0x54EF2C0, event=0x64E6AD0, accrue=None),
    "C": dict(setter=0x54CF3C0, dispatch=0x54CA6B0, credit=0x54EE690, bridge=0x1710, members=0x1928,
              history=0x4A78, dex=0x1330, table=0x14F0, base=0x14D8, hash=0x4EF4560, find=0x4EFF000,
              entry=0x582C250, activate=0x54EF7B0, event=0x64EBC18, accrue=None),
    "A": dict(setter=None, dispatch=0x2BEECD0, credit=0x2C00E90, bridge=0xBA0, members=0xDB8,
              history=0x3F08, dex=0x7C0, table=0x980, base=0x968, hash=0x2B6E540, find=0x26FE6D0,
              entry=0x26F6BD0, activate=0x2C01570, event=0x64E6AD0, accrue=0x2A8A8E0),
}


def f2b(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def signed(v):
    return v - (1 << 64) if v >> 63 else v


class Exchange(V.Bridge):
    """The deposit-vote harness with Bridge2 placed inside an exchange image of one layout."""

    def __init__(self, image, relative, layout, powers, members, fraction, places, known, patches=None):
        lay = self.lay = LAYOUTS[layout]
        self.layout = layout
        self.bridge = V.BRIDGE = S + lay["bridge"]
        V.MEMBERS, V.HISTORY = S + lay["members"], S + lay["history"]
        super().__init__(image, relative, powers, members, fraction, patches)
        mem = self.mem
        keep = {a: mem.bytes_at(a, n) for a, n in ((V.BRIDGE, 0x1F0), (V.MEMBERS, 0x18), (V.HISTORY, 0xA0))}
        mem.put_bytes(S, bytes(S_SIZE))
        for a, b in keep.items():
            mem.put_bytes(a, b)
        mem.put_bytes(DEXES, bytes(0x510))
        mem.put_bytes(TABLES, bytes(0x300))
        mem.put_bytes(ROWS, bytes(0x600))
        mem.put_bytes(S + lay["dex"], struct.pack("<QQQ", 1, DEXES, 1))
        mem.write(DEXES + 0x4A8, 8, TOTAL)
        # One-row presence tables (as in RE-011-node115-bridge-deposit-credit): DEX 0 and spot.
        for index, place in enumerate(places):
            if place is not None:
                table = TABLES + 0x100 * index
                header, koff = ((DEXES + 0x68, 0x80), (S + 0x3F8, 0x58))[index]
                mem.put_bytes(header, struct.pack("<QQ", table, 1))
                mem.put_bytes(table + koff, V.address(place))
        # The user table: rows served by Python, one per user, found by the first key byte.
        self.users = {}
        for user, (mark, lo, hi) in sorted(known.items()):
            row = self.new_row(user)
            mem.write(row + 0x3E, 1, mark)
            mem.write(row + 0x10, 8, lo)
            mem.write(row + 0x18, 8, hi)
        self.credit_log, self.live, self.bad_free = [], {}, 0

        def note(name, result, *args):
            def hook(m):
                self.credit_log.append((name,) + tuple(a(m) for a in args))
                if result is not None:
                    m.regs[x.RAX] = result
            return hook

        def who(r):
            return lambda m: mem.bytes_at(m.regs[r], 20)[0]
        calls = dict(self.m.calls)
        calls.update({
            lay["hash"]: lambda m: None,
            lay["find"]: self.find,
            lay["entry"]: self.entry,
            lay["activate"]: note("activate", None, lambda m: m.regs[x.RDI] - S, who(x.RSI)),
            0x4472EA0: note("credit", None, lambda m: m.regs[x.RDI] - DEXES, who(x.RSI), lambda m: m.regs[x.RDX]),
            relative[lay["event"]]: note("event", None),
            relative[V.SLOT_REPORT]: note("report", None),
            relative[V.SLOT_ALLOC]: self.alloc_live,
            relative[V.SLOT_DEALLOC]: self.free,
            V.REALLOC: self.realloc_live,
            0x44E0810: lambda m: None,
        })
        if lay["accrue"]:
            calls[lay["accrue"]] = note("accrue", None, who(x.RSI), lambda m: signed(m.regs[x.RDX]),
                                        lambda m: m.regs[x.RCX])
        self.m.calls = calls
        self.m.real = V.AllBut(calls)
        self.m.slots = {V.MEMCMP: self.memcmp, V.MEMCPY: self.memcpy, V.MEMMOVE: self.memcpy, **calls}

    def new_row(self, user):
        row = ROWS + 0x60 * len(self.users)
        self.users[user] = row
        return row

    def find(self, m):
        """Returns the bucket (here the row) of the user whose key the context points at, or 0."""
        m.regs[x.RAX] = self.users.get(self.mem.bytes_at(self.mem.read(m.regs[x.RDX], 8), 20)[0], 0)

    def entry(self, m):
        """The Entry built by the credit: word 0 is 0 for an occupied entry (bucket at +0x10), else the
        table, with the base at +8 and the 20-byte key at +0x18."""
        e, mem = m.regs[x.RDI], self.mem
        if mem.read(e, 8) == 0:
            row = mem.read(e + 0x10, 8)
            if row not in self.users.values():
                raise V.Failure("occupied entry with a foreign bucket")
            self.credit_log.append(("row", [u for u, r in self.users.items() if r == row][0], "o"))
        else:
            if (mem.read(e, 8), mem.read(e + 8, 8)) != (S + self.lay["table"], S + self.lay["base"]):
                raise V.Failure("vacant entry for another table")
            user = mem.bytes_at(e + 0x18, 20)[0]
            if user in self.users:
                raise V.Failure("vacant entry for a present user")
            row = self.new_row(user)
            self.credit_log.append(("row", user, "v"))
        m.regs[x.RAX] = row

    def alloc_live(self, m):
        self.alloc(m)
        self.live[m.regs[x.RAX]] = self.sizes[m.regs[x.RAX]]

    def realloc_live(self, m):
        old = m.regs[x.RDI]
        if old not in self.live:
            self.bad_free += 1
        self.live.pop(old, None)
        self.realloc(m)
        self.live[m.regs[x.RAX]] = self.sizes[m.regs[x.RAX]]

    def free(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        if self.live.get(at) != size:
            self.bad_free += 1
        self.live.pop(at, None)

    def set_fraction(self, fraction, time, second=1.0):
        m, mem, lay = self.m, self.mem, self.lay
        self.log, self.credit_log, self.bad_free = [], [], 0
        mem.put_bytes(S + 0x60, struct.pack("<iII", *time))
        lo, hi = lay["bridge"], lay["bridge"] + 0x1F0
        outside = (mem.bytes_at(S, lo), mem.bytes_at(S + hi, S_SIZE - hi))
        dex = mem.bytes_at(DEXES, 0x510)
        live = dict(self.live)
        if lay["setter"]:
            m.xmm = [x.POISON | x.POISON << 64] * 16
            m.xmm[0], m.xmm[1] = f2b(fraction), f2b(second)
            m.run(lay["setter"], {x.RDI: S, x.RSI: 0})
        else:
            mem.put_bytes(self.bridge + 0x50, struct.pack("<dd", fraction, second))
            m.run(lay["dispatch"], {x.RDI: S, x.RSI: 0})
        if (mem.bytes_at(S, lo), mem.bytes_at(S + hi, S_SIZE - hi)) != outside:
            raise V.Failure("the set step wrote S outside Bridge2")
        after = mem.bytes_at(DEXES, 0x510)
        if after[:0x4A8] + after[0x4B0:] != dex[:0x4A8] + dex[0x4B0:]:
            raise V.Failure("the set step wrote the DEX outside its total")
        if mem.bytes_at(self.bridge + 0x50, 16) != struct.pack("<dd", fraction, second):
            raise V.Failure("fraction pair not stored")
        # Sizes of the blocks the step allocated and kept (map growth, the user Vec given to the event writer).
        return {"bad_free": self.bad_free, "kept": sorted(s for p, s in self.live.items() if p not in live)}

    def parse(self):
        mem, bridge = self.mem, self.bridge
        rows = []
        for row in self.row_rings(bridge + 0x30, 0x88):
            cands = []
            for value in self.row_rings(row + 0x68, 0x60):
                cands.append((mem.bytes_at(value, 0x20), tuple(r[0] - 0x80 for r in self.ring(value + 0x20, 32)),
                              tuple(r[0] for r in self.ring(value + 0x40, 20))))
            rows.append({"event": mem.bytes_at(row, 0x40), "pending": mem.read(row + 0x40, 8) != 0,
                         "decided": mem.bytes_at(row + 0x48, 0x20), "cands": cands})
        users = {u: (mem.read(r + 0x3E, 1), mem.read(r + 0x10, 8), mem.read(r + 0x18, 8)) for u, r in self.users.items()}
        return {"rows": rows, "finished": self.ring(bridge + 0x160, 0x68),
                "ring": len(self.ring(bridge + 0x60, 0x50)), "bal": mem.read(bridge + 0x1C8, 8),
                "total": signed(mem.read(DEXES + 0x4A8, 8)), "users": users}


# ------------------------------------------------------------------ model

def stake_ok(powers, keys):
    total = sum(powers)
    if total > U64:                      # the total is a checked u64 sum: overflow fails the check
        return False
    voted = sum(powers[k - 1] for k in set(keys) if 1 <= k <= len(powers))
    return 2 * total < 3 * voted


def members_ok(fraction, voted, members):
    if fraction == 0.0:
        return True
    return float(len(set(voted) & set(members))) > fraction * float(len(members))


def model(pre, layout, powers, members, fraction, time, places, variant=None):
    """Expected state and credit log after a set step, from the native state before it."""
    post = dict(pre)
    post["rows"] = [dict(r) for r in pre["rows"]]
    post["finished"] = list(pre["finished"])
    users = {u: list(v) for u, v in pre["users"].items()}
    log, decisions = [], []
    for r in post["rows"]:
        if not r["pending"] and variant != "rescan_decided":
            continue
        picked = None
        for report, keys, voted in r["cands"]:
            f = fraction if variant != "stale_fraction" else r["_old"]
            if stake_ok(powers, keys) and members_ok(f, voted, members):
                picked = report
                if variant != "last_passing":
                    break
        if picked is None:
            continue
        r["pending"], r["decided"] = False, picked
        decisions.append((r["event"], picked))

    def row(user):
        log.append(("row", user, "o" if user in users else "v"))
        return users.setdefault(user, [0, 0, 0])
    for event, report in decisions:
        usd, user = struct.unpack_from("<Q", report)[0], report[8]
        when = time if variant != "zero_time" else (0, 0, 0)
        post["finished"].append(event + struct.pack("<QiII", usd, *when) + report[8:28])
        post["ring"] += 1
        if usd < 5_000_000 and variant != "credit_all":
            continue
        if post["bal"] + usd > U64:      # 0x44d6680 reports through the same slot, then saturates
            log.append(("report",))
            post["bal"] = U64
        else:
            post["bal"] += usd
        if user not in [p for p in places if p is not None]:
            row(user)[0] = 1
            log.append(("activate", 0, user))
        log.append(("credit", 0, user, usd))
        if post["total"] + usd > I64_MAX:
            log.append(("report",))
            post["total"] = I64_MAX
        else:
            post["total"] += usd
        log.append(("event",))
        if layout == "A":
            log.append(("accrue", user, usd, 0))
            continue
        stats, cents = row(user), usd // 10000 if variant != "dollars" else usd // 1_000_000
        for i in (1, 2):                 # signed adds; an overflow is reported, then saturates
            if stats[i] + cents > I64_MAX:
                log.append(("report",))
                stats[i] = I64_MAX
            else:
                stats[i] += cents
    post["users"] = {u: tuple(v) for u, v in users.items()}
    return post, log, decisions


VARIANTS = ("stale_fraction", "rescan_decided", "last_passing", "zero_time", "credit_all", "dollars")


# ------------------------------------------------------------------ scenarios

A_EV, B_EV, C_EV = (100, 5, 0, 0x44, 0), (100, 5, 1, 0x44, 0), (101, 2, 0, 0x45, 0)
FULL = 6_000_000
T1, T2, T3 = (10, 20, 30), (11, 0, 0), (-3, 86399, 999_999_999)
NAN, INF = float("nan"), float("inf")


def votes(spec, **kw):
    return [("vote",) + v for v in V.votes(spec, **kw)]


def set_(fraction, time=T2):
    return [("set", fraction, time)]


# Users already in the user table (mark, two totals) for some scenarios.
KNOWN = {"known_user": {USER: (0, 5, 7)}, "stats_overflow": {USER: (1, I64_MAX - 100, 3), OTHER: (0, 0, 0)}}


def scenarios():
    """Yield (name, powers, members, vote-time fraction, balance, places, steps)."""
    three, mem3 = (100, 100, 100), (33, 34, 35)
    none = (None, None)
    yield "member_gate_lowered", three, mem3, 0.5, 0, none, votes("V1 V2 V3 M33") + set_(0.4) + set_(1 / 3) + set_(0.3) + set_(0.0)
    for f in (0.0, -0.0, -0.5, 5e-324, NAN, INF, -INF, 0.25):
        yield "set_%016x" % f2b(f), three, mem3, 0.5, 0, none, votes("V1 V2 V3") + set_(f)
    yield "stake_moved_same_fraction", three, mem3, 0.0, 0, none, (
        votes("V1 V2") + [("powers", (100, 100, 10))] + set_(0.0, T3) + votes("V3"))
    yield "stake_moved_member_rule", three, mem3, 0.5, 0, none, (
        votes("V1 V2 M33 M34") + [("powers", (100, 100, 10))] + set_(0.5) + set_(0.7) + set_(0.5))
    yield "stake_gone", three, mem3, 0.5, 0, none, (
        votes("V1 V2 V3") + [("powers", (100, 100, 1000))] + set_(0.0) + [("powers", (1, 1, 1))] + set_(0.0))
    yield "reports_compete_user", three, mem3, 0.7, 0, none, (
        votes("V1 V2 V3 M33 M34") + votes("V1 V2 V3 M33 M34", user=OTHER, usd=FULL + 1) + set_(0.5))
    yield "reports_compete_usd", three, mem3, 0.7, 0, none, (
        votes("V1 V2 V3 M33 M34", usd=FULL + 2) + votes("V1 V2 V3 M33 M34", usd=FULL + 1) + set_(0.5))
    yield "reports_compete_one_passes", three, mem3, 0.7, 0, none, (
        votes("V1 V2 V3 M33", user=OTHER) + votes("V1 V2 V3 M33 M34") + set_(0.5))
    yield "three_events", three, mem3, 0.7, 0, none, (
        votes("V1 V2 V3 M33 M34", event=C_EV) + votes("V1 V2 V3 M33", event=B_EV, user=OTHER)
        + votes("V1 V2 V3 M33 M34 M35") + votes("V2 V3 M33 M34", event=(99, 1, 7, 0x11, 0)) + set_(0.5) + set_(0.0))
    yield "below_minimum", three, mem3, 0.5, 0, none, (
        votes("V1 V2 V3", usd=4_999_999) + votes("V1 V2 V3", event=B_EV, usd=5_000_000) + set_(0.0))
    yield "no_members", three, (), 0.5, 0, none, votes("V1 V2 V3") + set_(0.25) + set_(0.0)
    yield "members_left_out", three, mem3, 0.5, 0, none, votes("V1 V2 V3 M33 M34") + set_(0.9) + set_(0.6)
    yield "weight_overflow", ((1 << 64) - 1, 1), mem3, 0.5, 0, none, votes("V1 V2") + set_(0.0)
    yield "weights_tie", (66, 33, 0), mem3, 0.5, 0, none, votes("V1 V3") + set_(0.0) + votes("V2") + set_(0.0)
    for balance in ((1 << 64) - 1 - FULL, (1 << 64) - FULL):
        yield "balance_%d" % balance, (1,), mem3, 0.5, balance, none, votes("V1") + set_(0.0)
    for places in ((USER, None), (None, USER), (OTHER, OTHER), (USER, USER)):
        yield "places_%s_%s" % places, (1,), mem3, 0.5, 0, places, votes("V1") + set_(0.0)
    yield "known_user", three, mem3, 0.5, 0, none, votes("V1 V2 V3") + votes("V1 V2 V3", event=B_EV, user=OTHER) + set_(0.0)
    yield "stats_overflow", three, mem3, 0.5, 0, (None, OTHER), (
        votes("V1 V2 V3") + votes("V1 V2 V3", event=B_EV, user=OTHER) + set_(0.0))
    yield "already_decided", three, mem3, 0.0, 0, none, votes("V1 V2 V3") + set_(0.0) + votes("V1", event=B_EV) + set_(0.5)
    rng = random.Random(3923006)
    fractions = (0.0, -0.0, 0.25, 0.3, 1 / 3, 0.5, 2 / 3, 0.7, 1.0, NAN, -0.5)
    reports = ((USER, FULL),) * 5 + ((OTHER, FULL), (USER, FULL + 7), (USER, 4_999_999))
    for index in range(48):
        steps = []
        powers = ((100, 100, 100), (50, 1, 49, 7), (3, 3), (5, 0, 9))[index % 4]
        for _ in range(rng.choice((12, 18, 24))):
            pick = rng.random()
            if pick < 0.2:
                steps += set_(rng.choice(fractions), (rng.randint(-2, 9), rng.randint(0, 9), rng.randint(0, 9)))
            elif pick < 0.25:
                steps.append(("powers", tuple(rng.randint(0, 120) for _ in powers)))
            else:
                kind = "VM"[rng.random() < 0.4]
                voter = rng.randint(1, len(powers) + (index % 3 == 0)) if kind == "V" else rng.randint(33, 37)
                event = (rng.randint(100, 101), 5, rng.randint(0, 1), 0x44, 0)
                user, usd = rng.choice(reports)
                steps.append(("vote", kind, voter, event, usd, user, T1))
        steps += set_(0.0, T3)
        members = (33, 34, 35, 36)[:rng.randint(0, 4)]
        yield ("mixed_%02d" % index, powers, members, rng.choice((0.5, 0.7, 1.0, 1.0)), index, (None, None), steps)


# ------------------------------------------------------------------ running

def state_text(st):
    rows = []
    for r in st["rows"]:
        decided = "-" if r["pending"] else "%d:%d" % (struct.unpack_from("<Q", r["decided"])[0], r["decided"][8])
        groups = ",".join("%d:%d=%s/%s" % (struct.unpack_from("<Q", rep)[0], rep[8], ".".join(map(str, k)),
                                           ".".join(map(str, mm))) for rep, k, mm in r["cands"])
        rows.append("%d.%d[%s]%s" % (struct.unpack_from("<Q", r["event"])[0], struct.unpack_from("<Q", r["event"], 16)[0],
                                     decided, groups))
    fin = []
    for row in st["finished"]:
        block, _, log_index = struct.unpack_from("<QQQ", row)
        usd, days, secs, nanos = struct.unpack_from("<QiII", row, 0x40)
        fin.append("%d.%d=%d:%d@%d/%d/%d" % (block, log_index, usd, row[0x54], days, secs, nanos))
    return str(st["bal"]), " ".join(rows) or "-", " ".join(fin) or "-"


def comparable(st):
    """The finished map is compared as a set: where 0x44d6680 inserts is the vote packet's evidence."""
    out = dict(st)
    out["rows"] = [(r["event"], r["pending"], r["decided"] if not r["pending"] else None, r["cands"]) for r in st["rows"]]
    out["finished"] = sorted(st["finished"])
    return out


COLUMNS = ("scenario", "powers", "members", "fraction", "balance", "places", "step", "argument", "time",
           "decided", "credit_log", "balance_after", "votes_after", "finished_after")


def run_scenario(image, relative, layout, spec, patches=None, variant=None):
    name, powers, members, fraction, balance, places, steps = spec
    ex = Exchange(image, relative, layout, powers, members, fraction, places, KNOWN.get(name, {}), patches)
    ex.mem.write(ex.bridge + 0x1C8, 8, balance)
    out, stats, records = [], {"sets": 0, "decisions": 0, "credited": 0, "mismatches": 0, "bad_frees": 0}, []
    memory = []
    head = (name, ",".join(map(str, powers)) or "-", ",".join(map(str, members)) or "-", "%016x" % f2b(fraction),
            str(balance), ",".join("-" if p is None else str(p) for p in places))
    old_fraction = fraction
    for step in steps:
        if step[0] == "powers":
            powers = step[1]
            ex.set_powers(powers)
            out.append("\t".join(head + ("P", ",".join(map(str, powers)), "-", "-", "-") + state_text(ex.parse())))
            continue
        if step[0] == "vote":
            kind, voter, event, usd, user, time = step[1:]
            result, detail, credited = ex.vote(kind, voter, event, usd, user, time)
            out.append("\t".join(head + ("%s%d" % (kind, voter), "%s/%d:%d" % (".".join(map(str, event)), usd, user),
                                         "/".join(map(str, time)), "%s|%s|%s" % (result, detail, credited), "-")
                                 + state_text(ex.parse())))
            continue
        _, new, time = step
        pre = ex.parse()
        for r in pre["rows"]:
            r["_old"] = old_fraction
        try:
            effects = ex.set_fraction(new, time)
        except (x.Halt, x.EvidenceError, x.Panicked, V.Failure) as err:
            return None, {"halt": str(err)}, [], ex.m.seen
        except (KeyError, IndexError, ValueError, OverflowError, MemoryError) as err:
            # Only mutated bodies get here (the fixtures leave the mapped range); unpatched runs never do.
            return None, {"halt": "%s: %s" % (type(err).__name__, err)}, [], ex.m.seen
        post = ex.parse()
        memory.append(effects)
        stats["bad_frees"] += effects["bad_free"]
        want, log, decisions = model(pre, layout, powers, members, new, time, places)
        records.append((pre, post, list(ex.credit_log), (layout, powers, members, new, time, places)))
        ok = comparable(post) == comparable(want) and ex.credit_log == log
        stats["sets"] += 1
        stats["decisions"] += len(decisions)
        stats["credited"] += sum(1 for _, rep in decisions if struct.unpack_from("<Q", rep)[0] >= 5_000_000)
        stats["mismatches"] += not ok
        if not ok and DEBUG:
            print("MISMATCH", layout, name, new, time, "\n got", state_text(post), post["total"], post["users"], ex.credit_log,
                  "\n want", state_text(want), want["total"], want["users"], log, "\n pre", state_text(pre))
        decided = ";".join("%d.%d:%d:%d" % (struct.unpack_from("<Q", ev)[0], struct.unpack_from("<Q", ev, 16)[0],
                                             struct.unpack_from("<Q", rep)[0], rep[8]) for ev, rep in decisions)
        credit = ";".join(",".join(map(str, e)) for e in ex.credit_log) if layout != "A" else "-"
        out.append("\t".join(head + ("F", "%016x" % f2b(new), "/".join(map(str, time)), decided or "-", credit or "-")
                             + state_text(post)))
        old_fraction = new
    stats["memory"] = memory
    return out, stats, records, ex.m.seen


def jcc_sites(image, start):
    s, e = image.exact_fde(start)
    return [(r.va, r.va if r.data[0] != 0x0F else r.va + 1, r.data[0] if r.data[0] != 0x0F else r.data[1])
            for r in x.decode_range(image, s, e) if r.op == "jcc"]


def fde_facts(image, start, seen):
    s, e = image.exact_fde(start)
    rows = x.decode_range(image, s, e)
    return {"fde": ["%#x" % s, "%#x" % e], "bytes": e - s, "instructions": len(rows),
            "instructions_reached": sum(1 for r in rows if r.va in seen),
            "sha256": hashlib.sha256(bytes(image.blob[image.offset(s):image.offset(e - 1) + 1])).hexdigest()}


# (address, bytes, meaning): the call shapes that bind the dispatcher case-0 object to Bridge2.
ANCHORS = (
    (0x58698D3, "498db6a00b0000", "vote handler 0x5869820: rsi = S+0xba0 (Bridge2) for the vote step 0x44d6400"),
    (0x58698C4, "498d86b80d0000", "vote handler 0x5869820: member set S+0xdb8"),
    (0x54CAECE, "488db5b80b0000", "dispatcher 0x54cae80 case 0: rsi = S+0xbb8 (Bridge2+0x18) for 0x36879a0"),
    (0x54CAF31, "e8ca3289fe", "dispatcher 0x54cae80: call 0x3d5e200 on the scan result"),
    (0x54CAF86, "3c06", "dispatcher 0x54cae80: event tag 6 ends the decided list"),
    (0x54CB00B, "e860300200", "dispatcher 0x54cae80: call 0x54ee070 per decided deposit"),
    (0x54EE08D, "4881c7a00b0000", "credit 0x54ee070: rdi = S+0xba0 for the finish slot 0x64e7a50"),
    (0x54CF1F1, "b9f00b0000", "setter 0x54cf1b0 selector 0 writes S+0xbf0 (Bridge2+0x50)"),
    (0x5869C03, "498db610170000", "vote handler 0x5869b50: rsi = S+0x1710 (Bridge2 of layout C)"),
    (0x5869BF4, "498d8628190000", "vote handler 0x5869b50: member set S+0x1928"),
    (0x54CA6FE, "488db528170000", "dispatcher 0x54ca6b0 case 0: rsi = S+0x1728 (Bridge2+0x18) for 0x36879a0"),
    (0x54CA761, "e89a3a89fe", "dispatcher 0x54ca6b0: call 0x3d5e200 on the scan result"),
    (0x54CA83B, "e8503e0200", "dispatcher 0x54ca6b0: call 0x54ee690 per decided deposit"),
    (0x54EE6AD, "4881c710170000", "credit 0x54ee690: rdi = S+0x1710 for the finish slot 0x64e7a50"),
    (0x54CF401, "b960170000", "setter 0x54cf3c0 selector 0 writes S+0x1760 (Bridge2+0x50)"),
    (0x2BEED1E, "488db5b80b0000", "dispatcher 0x2beecd0 case 0: rsi = S+0xbb8"),
    (0x2BEEE5B, "e830200100", "dispatcher 0x2beecd0: call 0x2c00e90 per decided deposit"),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    relative = image.relative()
    for at, want, what in ANCHORS:
        got = bytes(image.blob[image.offset(at):image.offset(at) + len(want) // 2]).hex()
        if got != want:
            raise SystemExit("anchor %#x (%s): bytes are %s" % (at, what, got))
    specs = list(scenarios())
    table, totals, seen, records = {}, {}, set(), {}
    memory = {}
    for layout in ("B", "C", "A"):
        rows, agg, recs = [], {"sets": 0, "decisions": 0, "credited": 0, "mismatches": 0, "bad_frees": 0, "halts": 0}, []
        for spec in specs:
            out, st, rec, s_seen = run_scenario(image, relative, layout, spec)
            seen |= s_seen
            if out is None:
                agg["halts"] += 1
                print("halt", layout, spec[0], st)
                continue
            rows += out
            recs += rec
            memory[layout, spec[0]] = st.pop("memory")
            for k in st:
                agg[k] += st[k]
        table[layout], totals[layout], records[layout] = rows, agg, recs
    def bridge_only(layout):
        return [r.split("\t")[:10] + r.split("\t")[11:] for r in table[layout]]
    same_bridge = {k: bridge_only(k) == bridge_only("B") for k in ("A", "C")}
    negatives = {}
    for variant in VARIANTS:
        caught = 0
        for pre, post, log, (layout, powers, members, new, time, places) in records["B"]:
            want, wlog, _ = model(pre, layout, powers, members, new, time, places, variant)
            caught += comparable(post) != comparable(want) or log != wlog
        negatives[variant] = caught
    # Mutation: flip every conditional jump of the case-0 continuation of 0x54cae80, of 0x3d5e200 and of
    # 0x54ee070 (run in layout B) and of 0x54ee690 (layout C), on the scenarios in which something is decided.
    # A mutant is killed if a step halts, leaves the model, or changes the oracle rows, a bad free or the
    # blocks a step keeps.
    deciding = [spec for spec in specs if any(r.split("\t")[6] == "F" and r.split("\t")[9] != "-"
                                                for r in table["B"] if r.split("\t")[0] == spec[0])]
    sites = [("B",) + j for j in jcc_sites(image, LAYOUTS["B"]["dispatch"]) if 0x54CAEE2 <= j[0] < 0x54CB042]
    sites += [("B",) + j for j in jcc_sites(image, MAP) + jcc_sites(image, LAYOUTS["B"]["credit"])]
    sites += [("C",) + j for j in jcc_sites(image, LAYOUTS["C"]["credit"])]
    mutants = []
    for layout, va, at, opcode in sites:
        killed = 0
        for spec in deciding:
            out, st, _, _ = run_scenario(image, relative, layout, spec, {at: opcode ^ 1})
            base = [r for r in table[layout] if r.split("\t")[0] == spec[0]]
            killed += (out is None or st["mismatches"] > 0 or st["bad_frees"] > 0 or out != base
                       or st["memory"] != memory[layout, spec[0]])
        mutants.append({"va": "%#x" % va, "layout": layout, "reached": va in seen, "killed_scenarios": killed})
    summary = {
        "target_sha256": x.SHA256,
        "deposit_vote_packet_verify_sha256": VOTES_SHA256,
        "functions": {"%#x" % f: fde_facts(image, f, seen) for f in (MAP, LAYOUTS["B"]["credit"], LAYOUTS["C"]["credit"], LAYOUTS["A"]["credit"], SCAN, FINISH, STAKE)},
        "anchors": [{"va": "%#x" % a, "bytes": b, "meaning": w} for a, b, w in ANCHORS],
        "scenarios": len(specs),
        "rows": {k: len(v) for k, v in table.items()},
        "totals": totals,
        "layouts_equal_b_outside_the_credit_log": same_bridge,
        "negative_controls_caught_sets": negatives,
        "mutation_scenarios": len(deciding),
        "mutants": {"sites": len(mutants), "killed": sum(1 for r in mutants if r["killed_scenarios"]),
                    "survived_reached": [r["va"] for r in mutants if r["reached"] and not r["killed_scenarios"]],
                    "unreached": [r["va"] for r in mutants if not r["reached"]]},
    }
    files = {
        "oracle.tsv": "\t".join(COLUMNS) + "\n" + "\n".join(table["B"]) + "\n",
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "mutants.tsv": "va\tlayout\treached\tkilled_scenarios_of_%d\n" % len(deciding)
                       + "\n".join("%s\t%s\t%d\t%d" % (r["va"], r["layout"], r["reached"], r["killed_scenarios"])
                                   for r in mutants) + "\n",
    }
    status = 0
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            print("differs: %s" % name)
            status = 1
    print(json.dumps({k: summary[k] for k in ("scenarios", "rows", "totals", "layouts_equal_b_outside_the_credit_log",
                                               "negative_controls_caught_sets", "mutation_scenarios", "mutants")}, indent=1, sort_keys=True))
    bad = any(t["mismatches"] or t["halts"] or t["bad_frees"] for t in totals.values())
    if bad or not all(same_bridge.values()) or not all(negatives.values()) or summary["mutants"]["survived_reached"]:
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
