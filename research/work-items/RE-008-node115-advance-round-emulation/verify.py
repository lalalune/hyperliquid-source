#!/usr/bin/env python3
"""RE-008 #3926: emulate node #115 round advancement at 0x2e19920 over exact vectors.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets the bytes of
0x2e19920 and of the three date/time helpers it calls through slots 0x64e0f70,
0x64e0f78 and 0x64e0aa0. Every other callee is a recording stub. The default mode
re-derives facts.tsv, advance.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

ADVANCE, ADVANCE_END = 0x2E19920, 0x2E1A118
DROP_TC, DROP_TIMEOUTS, NOW = 0x2DF8F70, 0x2DFBD90, 0x5C842E0
SLOTS = {  # slot -> R_X86_64_RELATIVE target
    0x64E86F0: 0x595CB30,  # proposer for (schedule, round, set round)
    0x64E7508: 0x4ECA000,  # round event sink
    0x64E5B78: 0x57E7100,  # counter under the lock at state+0xad8
    0x64E0F70: 0x15ED960,  # f64 seconds -> duration (executed)
    0x64E0F78: 0x162A9A0,  # time-of-day + duration (executed)
    0x64E0AA0: 0x16290D0,  # date + days (executed)
    0x64E0840: 0x5CF1FC0,  # timer reset
    0x64DF830: 0x1680C10,  # overflow panic
    0x64DF4A0: 0x635DE30,  # free
    0x64E01F8: 0x5BB59D0,  # lock slow path
    0x64E0F38: 0x5BB5650,  # unlock slow path
}
EXECUTED = frozenset({0x15ED960, 0x162A9A0, 0x16290D0})
MEMCPY_SLOT = 0x64DF508  # imported symbol, no RELATIVE record
MEMCPY_MARK = x.MARK_BASE + 0x500
PACING_F64, FALLBACK_TIME = 0x459038, 0x4679D0
NONE_TAG = 0x8000000000000001
U64 = (1 << 64) - 1
SELF = bytes(range(0x31, 0x31 + 20))
OTHER = bytes(range(0x61, 0x61 + 20))
NOW_SECS, NOW_NANOS = 5000, 250_000_000
DATE_2026_12_16 = 2026 << 13 | 350 << 4 | 0o12
# Packed dates (year << 13 | ordinal << 4 | year flags) for the date-roll vectors; the last is
# the date of NaiveDateTime::MAX at .rodata 0x4679d0.
DATE_2026_12_31 = 2026 << 13 | 365 << 4 | 0o12
DATE_2028_12_30 = 2028 << 13 | 365 << 4 | 0o04
DATE_2028_12_31 = 2028 << 13 | 366 << 4 | 0o04
DATE_MAX = 262142 << 13 | 365 << 4 | 0o16
# Last days of years whose successor pins the leap rule (2028, 2032, 2400), the century rule
# (2100 is common), the wrap of the low flag bits to 7 (2030) and the year bound (262142 is the
# last valid year, reached without the fallback).
DATE_2027_12_31 = 2027 << 13 | 365 << 4 | 0o13
DATE_2029_12_31 = 2029 << 13 | 365 << 4 | 0o16
DATE_2031_12_31 = 2031 << 13 | 365 << 4 | 0o11
DATE_2099_12_31 = 2099 << 13 | 365 << 4 | 0o12
DATE_2399_12_31 = 2399 << 13 | 365 << 4 | 0o13
DATE_262141_12_31 = 262141 << 13 | 365 << 4 | 0o15

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
TC = x.HEAP_BASE + 0x20000
METRIC_LOCK = x.HEAP_BASE + 0x30000
CELL_LOCK = x.HEAP_BASE + 0x31000
TIMER_PRIMARY = x.HEAP_BASE + 0x32000
TIMER_LEADER = x.HEAP_BASE + 0x33000
ERR_BUF = x.HEAP_BASE + 0x34000


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


# When this packet was written the shared decoder (tools/x86_115.py, whose digest
# RE-003-shared-x86-interpreter-115 pins) stopped at two forms reached here: `lock cmpxchg r/m8, r8`
# (f0 0f b0, the lock fast path in 0x2e19920, also with REX.B) and `shld r/m64, r64, cl` (48 0f a5, in
# 0x15ed960), and this file decoded them locally as the 0f b1 / 0f ad forms narrowed to byte width or
# turned into a left shift. Since e8c0cda104 (RE-011 #3922) the shared decoder decodes 0f b0 and 0f a5
# itself, at any prefix. The packet still admits only the two audited forms: every 0f b0 / 0f a5
# instruction the shared decoder returns must be one of them, must equal the former local decoding,
# and is recorded as a `local_decode` site. Any other form of the two opcodes is refused.
LOCAL_SITES = {}


def former_local_decoding(raw, va, p):
    sub = raw[:p + 1] + bytes([0xB1 if raw[p + 1] == 0xB0 else 0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    if raw[p + 1] == 0xB0:
        require(row.op == "cmpxchg" and row.b[0] == "r" and row.b[1] < 4, "byte cmpxchg register")
        row.width = 1
    else:
        require(row.op == "shrd" and row.target is None, "shld by cl")
        row.op = "shld"
    return row


def decode_local_forms(read, va):
    row = SHARED_DECODE(read, va)
    raw = bytes(read(va, 16))
    p = 0
    while raw[p] in (0x66, 0xF2, 0xF3, 0xF0, 0x2E):
        p += 1
    prefixes = raw[:p]
    rex = raw[p] if 0x40 <= raw[p] <= 0x4F else 0
    p += 1 if rex else 0
    if raw[p] != 0x0F or raw[p + 1] not in (0xB0, 0xA5):
        return row
    byte_cmpxchg = raw[p + 1] == 0xB0 and prefixes == b"\xf0" and rex in (0, 0x41)
    shld_cl = raw[p + 1] == 0xA5 and prefixes == b"" and rex == 0x48
    if not (byte_cmpxchg or shld_cl):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    local = former_local_decoding(raw, va, p)
    require((row.size, row.op, row.width, row.a, row.b, row.target)
            == (local.size, local.op, local.width, local.a, local.b, local.target),
            "shared decoding of %#x differs from the audited local decoding" % va)
    LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, row.width, repr(row.a), repr(row.b))
    return row


SHARED_DECODE = x.decode


class local_forms:
    def __enter__(self):
        x.decode = decode_local_forms

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


class Run:
    def __init__(self, img, case, patches=None):
        self.img, self.case, self.events = img, case, []
        m = x.Machine(img, patches)
        m.real = EXECUTED
        for slot, target in SLOTS.items():
            m.memory.statics[slot] = target
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.calls[DROP_TC] = lambda cpu: self.events.append(("drop_tc", cpu.regs[x.RDI] - TC))
        m.calls[DROP_TIMEOUTS] = lambda cpu: self.events.append(("drop_timeouts", cpu.regs[x.RDI] - STATE))
        m.calls[NOW] = self.on_now
        m.slots[0x595CB30] = self.on_proposer
        m.slots[0x4ECA000] = self.on_event
        m.slots[0x57E7100] = self.on_counter
        m.slots[0x5CF1FC0] = self.on_timer
        m.slots[0x635DE30] = lambda cpu: self.events.append(("free", cpu.regs[x.RDI] - ERR_BUF, cpu.regs[x.RSI]))
        m.slots[MEMCPY_MARK] = self.on_memcpy
        for target in (0x1680C10, 0x5BB59D0, 0x5BB5650):
            m.slots[target] = self.on_unexpected
        m.memory.reset()
        self.m = m

    def on_unexpected(self, cpu):
        raise x.Panicked("unexpected slow path or panic")

    def on_now(self, cpu):
        require(cpu.regs[x.RDI] == 1, "clock id")
        self.events.append(("now",))
        cpu.regs[x.RAX] = NOW_SECS
        cpu.regs[x.RDX] = NOW_NANOS
        cpu.keep_rdx = True

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        round_ = r[x.RDX]
        self.events.append(("proposer", round_, r[x.RCX]))
        answer = proposer_answer(self.case, round_)
        out = r[x.RDI]
        if answer in ("self", "other"):
            mem.write(out, 1, 0x2E)
            mem.put_bytes(out + 1, SELF if answer == "self" else OTHER)
        else:
            mem.write(out, 1, 0x13)
            mem.write(out + 8, 8, 5)
            mem.write(out + 0x10, 8, ERR_BUF)

    def on_event(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STATE + 0x3D8, "event sink")
        ev = r[x.RSI]
        has_tc = mem.read(ev, 1)
        fields = [has_tc, mem.read(ev + 1, 1) if has_tc else None, mem.read(ev + 8, 8),
                  mem.read(ev + 0xA0, 8), mem.read(ev + 0xA8, 8)]
        if has_tc:
            # Proposer results for the previous and the next round, 0x48 bytes each.
            for base in (ev + 0x10, ev + 0x58):
                tag, who = mem.read(base, 1), mem.bytes_at(base + 1, 20)
                fields.append("self" if tag == 0x2E and who == SELF else
                              "other" if tag == 0x2E and who == OTHER else f"tag{tag:#x}")
        self.events.append(("event", tuple(fields)))

    def on_counter(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == METRIC_LOCK + 0x18 and mem.read(METRIC_LOCK + 0x10, 1) == 1, "counter under lock")
        self.events.append(("counter", r[x.RSI] & 0xFFFFFFFF, r[x.RDX] & 0xFFFFFFFF))

    def on_timer(self, cpu):
        r = cpu.regs
        name = {TIMER_PRIMARY: "primary", TIMER_LEADER: "leader"}[r[x.RDI]]
        self.events.append(("timer", name, r[x.RSI], r[x.RDX] & 0xFFFFFFFF))

    def on_memcpy(self, cpu):
        r, mem = cpu.regs, cpu.memory
        mem.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        self.events.append(("memcpy", r[x.RDI] - STATE, r[x.RSI] - TC, r[x.RDX]))
        cpu.regs[x.RAX] = r[x.RDI]


def tc_bytes(round_, present):
    if not present:
        return struct.pack("<Q", NONE_TAG) + bytes(range(0x88))
    return struct.pack("<QQQ", 3, 0, 0) + struct.pack("<Q", round_) + bytes(range(0x70))


def cases():
    """cur/voted: state+0xae0/+0xae8; leader: round whose proposer is this node (None: never,
    "error": the lookup fails); local/cell: (tag, value) at state+0x78 and in the shared cell;
    date/now: packed date at state+0xb9c and (seconds, nanoseconds) of the time of day at
    state+0xba0; timers: pre-state bytes at +0xaa0 (primary timer armed) and +0xac0 (leader
    timer armed)."""
    base = dict(cur=10, voted=9, tc=False, leader=None, pacing=True, local=(2, 0), cell=(2, 0),
                date=DATE_2026_12_16, now=(100, 0), timers=(0, 0))
    rows = [
        ("A01", dict(cert=9)),
        ("A02", dict(cert=9, tc=True)),
        ("A03", dict(cert=0, cur=1, voted=0)),
        ("A04", dict(cert=10)),
        ("A05", dict(cert=10, voted=10)),
        ("A06", dict(cert=10, tc=True, voted=10)),
        ("A07", dict(cert=10, tc=True, voted=9)),
        ("A08", dict(cert=12, tc=True)),
        ("A09", dict(cert=12)),
        ("A10", dict(cert=12, voted=12)),
        ("A11", dict(cert=12, leader=13)),
        ("A12", dict(cert=12, leader="error")),
        ("A13", dict(cert=12, pacing=False)),
        ("A14", dict(cert=U64, cur=U64)),
        ("A15", dict(cert=U64 - 1, cur=5, tc=True, leader=U64)),
        ("A16", dict(cert=12, now=(86_399, 990_000_000))),
        ("A17", dict(cert=12, local=(0, 0), cell=(1, 11))),
        ("A18", dict(cert=12, local=(0, 0), cell=(1, 13))),
        ("A19", dict(cert=12, local=(0, 0), cell=(1, 12))),
        ("A20", dict(cert=12, local=(1, 20), cell=(2, 0))),
        ("A21", dict(cert=12, local=(1, 5), cell=(2, 0))),
        ("A22", dict(cert=12, local=(0, 0), cell=(0, 99))),
        ("A23", dict(cert=0, cur=0, voted=0, tc=True, leader=1)),
        # Review finding 1: a TC for a later round while +0xae8 equals the current round.
        # The kind is 2 because `cmove` at 0x2e199ef tests cert == cur before voted == cur.
        ("A24", dict(cert=12, tc=True, voted=10)),
        ("A25", dict(cert=12, tc=True, voted=10, leader=13)),
        # Review finding 2: both timer bytes armed before the call. The only stores are
        # `mov byte [r15+0xaa0], 1` (0x2e19e63) and `mov byte [r15+0xac0], 1` (0x2e19f45).
        ("A26", dict(cert=12, timers=(1, 1))),
        ("A27", dict(cert=12, leader="error", timers=(1, 1))),
        ("A28", dict(cert=12, leader=13, timers=(1, 1))),
        ("A29", dict(cert=10, tc=True, voted=10, timers=(1, 1))),
        ("A30", dict(cert=9, tc=True, timers=(1, 1))),
        # Minimum vote time boundaries: leap second kept, left and left exactly, a whole-second
        # carry, year ends (common, leap Dec 30 and Dec 31), the NaiveDateTime::MAX fallback,
        # pacing off inside a leap second, and a last voted round above the certificate.
        ("A31", dict(cert=12, now=(59, 1_500_000_000))),
        ("A32", dict(cert=12, now=(59, 1_960_000_000))),
        ("A33", dict(cert=12, now=(59, 1_950_000_000))),
        ("A34", dict(cert=12, now=(100, 950_000_000))),
        ("A35", dict(cert=12, date=DATE_2026_12_31, now=(86_399, 990_000_000))),
        ("A36", dict(cert=12, date=DATE_2028_12_30, now=(86_399, 990_000_000))),
        ("A37", dict(cert=12, date=DATE_2028_12_31, now=(86_399, 990_000_000))),
        ("A38", dict(cert=12, date=DATE_MAX, now=(86_399, 990_000_000))),
        ("A39", dict(cert=12, pacing=False, now=(59, 1_500_000_000))),
        ("A40", dict(cert=12, voted=13)),
        # Shared cell: a tag-0 seed fills an unset cell, an unset seed disables the update even
        # below the certificate, a stale certificate skips it, and the TC path updates it.
        ("A41", dict(cert=12, local=(0, 7), cell=(2, 0))),
        ("A42", dict(cert=12, local=(2, 0), cell=(1, 5))),
        ("A43", dict(cert=9, local=(0, 0), cell=(1, 5))),
        ("A44", dict(cert=10, tc=True, voted=10, local=(0, 0), cell=(2, 0))),
        # Round-2 review: year ends into leap years (A45, A47; A49 by the 400-year rule), the
        # flag wrap to 7 (A46), a common century year (A48) and the last valid year (A50).
        ("A45", dict(cert=12, date=DATE_2027_12_31, now=(86_399, 990_000_000))),
        ("A46", dict(cert=12, date=DATE_2029_12_31, now=(86_399, 990_000_000))),
        ("A47", dict(cert=12, date=DATE_2031_12_31, now=(86_399, 990_000_000))),
        ("A48", dict(cert=12, date=DATE_2099_12_31, now=(86_399, 990_000_000))),
        ("A49", dict(cert=12, date=DATE_2399_12_31, now=(86_399, 990_000_000))),
        ("A50", dict(cert=12, date=DATE_262141_12_31, now=(86_399, 990_000_000))),
    ]
    return [(ident, {**base, **over}) for ident, over in rows]


def proposer_answer(case, round_):
    if case["leader"] == "error":
        return "error"
    return "self" if case["leader"] == round_ else "other"


def setup(run):
    c, mem = run.case, run.m.memory
    w = mem.write
    w(STATE + 0xAE0, 8, c["cur"])
    w(STATE + 0xAE8, 8, c["voted"])
    w(STATE + 0x760, 8, 77)
    mem.put_bytes(STATE + 0xBC0, SELF)
    w(STATE + 0xBD4, 1, int(c["pacing"]))
    # min vote time (+0xb90) and the time it is derived from (+0xb9c): date, seconds, fraction.
    w(STATE + 0xB90, 4, 0x11)
    w(STATE + 0xB94, 4, 0x22)
    w(STATE + 0xB98, 4, 0x33)
    w(STATE + 0xB9C, 4, c["date"])
    w(STATE + 0xBA0, 4, c["now"][0])
    w(STATE + 0xBA4, 4, c["now"][1])
    # Local value at state+0x78 (tag dword, value at +0x80) and the cell behind the lock at state+0xa8.
    w(STATE + 0x78, 8, c["local"][0])
    w(STATE + 0x80, 8, c["local"][1])
    for i in range(2, 6):
        w(STATE + 0x78 + 8 * i, 8, 0x1000 + i)
    w(STATE + 0xA8, 8, CELL_LOCK)
    w(CELL_LOCK + 0x10, 1, 0)
    w(CELL_LOCK + 0x18, 8, c["cell"][0])
    w(CELL_LOCK + 0x20, 8, c["cell"][1])
    w(STATE + 0xAD8, 8, METRIC_LOCK)
    w(METRIC_LOCK + 0x10, 1, 0)
    w(STATE + 0xA98, 8, TIMER_PRIMARY)
    w(STATE + 0xA88, 8, 3)
    w(STATE + 0xA90, 4, 900_000_000)
    w(STATE + 0xAB8, 8, TIMER_LEADER)
    w(STATE + 0xAA8, 8, 1)
    w(STATE + 0xAB0, 4, 100_000_000)
    # Timeout collection at +0x818, last TC at +0x838, counter +0x8c8, flags +0x8d0.
    for i, word in enumerate((4, 0xDEAD000, 2, 7)):
        w(STATE + 0x818 + 8 * i, 8, word)
    mem.put_bytes(STATE + 0x838, b"\x5a" * 0x90)
    w(STATE + 0x8C8, 8, 6)
    w(STATE + 0x8D0, 2, 0x0101)
    w(STATE + 0xAA0, 1, c["timers"][0])
    w(STATE + 0xAC0, 1, c["timers"][1])
    mem.put_bytes(TC, tc_bytes(c["cert"], c["tc"]))


TRACKED = {  # state ranges reported by name
    "round": (0xAE0, 8), "timeouts": (0x818, 0x20), "last_tc": (0x838, 0x90), "counter": (0x8C8, 8),
    "flags": (0x8D0, 2), "primary": (0xAA0, 1), "leader": (0xAC0, 1), "min_vote": (0xB90, 12),
}


def run_case(img, ident, case, patches=None):
    run = Run(img, case, patches)
    setup(run)
    mem = run.m.memory
    before = mem.bytes_at(STATE, STATE_SIZE)
    cell_before = mem.bytes_at(CELL_LOCK + 0x18, 0x30)
    rax = run.m.run(ADVANCE, {x.RDI: STATE, x.RSI: case["cert"], x.RDX: TC})
    after = mem.bytes_at(STATE, STATE_SIZE)
    covered = set()
    out = {"al": rax & 0xFF}
    for name, (off, size) in TRACKED.items():
        covered.update(range(off, off + size))
        out[name] = after[off:off + size].hex() if after[off:off + size] != before[off:off + size] else "="
    stray = [i for i in range(STATE_SIZE) if before[i] != after[i] and i not in covered]
    require(not stray, f"{ident}: untracked state writes at {[hex(i) for i in stray[:4]]}")
    cell_after = mem.bytes_at(CELL_LOCK + 0x18, 0x30)
    out["cell"] = "=" if cell_after == cell_before else cell_after[:16].hex()
    require(mem.read(CELL_LOCK + 0x10, 1) == 0 and mem.read(METRIC_LOCK + 0x10, 1) == 0, f"{ident}: lock held")
    out["events"] = run.events
    return out


def describe(out):
    """Fold the raw state into the fields the Rust model exposes plus native-only effects."""
    round_ = out["round"]
    fields = {
        "al": str(out["al"]),
        "new_round": "=" if round_ == "=" else str(int.from_bytes(bytes.fromhex(round_), "little")),
        "timeouts": out["timeouts"],
        "last_tc": "=" if out["last_tc"] == "=" else ("none" if out["last_tc"].startswith(
            NONE_TAG.to_bytes(8, "little").hex()) else "some"),
        "counter": out["counter"], "flags": out["flags"], "primary": out["primary"], "leader": out["leader"],
        "min_vote": out["min_vote"], "cell": out["cell"],
    }
    effects = []
    for ev in out["events"]:
        if ev[0] == "event":
            effects.append("event:" + ":".join("-" if f is None else str(f) for f in ev[1]))
        elif ev[0] == "counter":
            effects.append(f"counter:{ev[1]}:{ev[2]}")
        elif ev[0] == "proposer":
            effects.append(f"proposer:{ev[1]}:{ev[2]}")
        elif ev[0] == "timer":
            effects.append(f"timer:{ev[1]}:{ev[2]}.{ev[3]:09d}")
        elif ev[0] == "memcpy":
            effects.append(f"memcpy:+{ev[1]:#x}:{ev[3]:#x}")
        elif ev[0] == "free":
            effects.append(f"free:{ev[2]}")
        else:
            effects.append(":".join(str(v) for v in ev))
    fields["effects"] = ";".join(effects) or "-"
    return fields


COLUMNS = ("id", "cur_round", "last_voted", "cert_round", "tc", "leader_of", "pacing", "date", "now",
           "local", "cell_in", "timers_in",
           "al", "new_round", "timeouts", "last_tc", "counter", "flags", "primary", "leader", "min_vote", "cell",
           "effects")


def advance_table(img, patches=None):
    rows = []
    for ident, case in cases():
        head = (ident, str(case["cur"]), str(case["voted"]), str(case["cert"]), "some" if case["tc"] else "none",
                "none" if case["leader"] is None else str(case["leader"]), str(int(case["pacing"])),
                "%#x" % case["date"], "%d.%09d" % case["now"], "%d:%d" % case["local"], "%d:%d" % case["cell"],
                "%d:%d" % case["timers"])
        try:
            fields = describe(run_case(img, ident, case, patches))
            rows.append(head + tuple(fields[c] for c in COLUMNS[len(head):]))
        except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as exc:
            rows.append(head + ("halt",) + ("-",) * (len(COLUMNS) - len(head) - 2)
                        + (type(exc).__name__ + ":" + str(exc)[:48].replace(" ", "_"),))
    return rows


CONTROLS = [
    ("C01", 0x2E1994B, "72", "76", "jb->jbe: an equal certificate round is stale"),
    ("C02", 0x2E1995F, "45", "44", "cmovne->cmove in the saturating successor"),
    ("C03", 0x2E199EB, "02", "03", "transition kind for a skipped round"),
    ("C04", 0x2E19B7D, "07", "05", "counter code xor constant"),
    ("C05", 0x2E19BD6, "02", "03", "unset-cell tag"),
    ("C06", 0x2E19C02, "01", "00", "cell tag compared with 0 instead of 1"),
    ("C07", 0x2E19C09, "76", "77", "jbe->ja: the cell keeps the smaller round"),
    ("C08", 0x2E19C52, "0f84", "0f85", "last-voted pacing guard inverted"),
    ("C09", 0x2E19C76, "00", "01", "pacing flag sense inverted"),
    ("C10", 0x2E19DF8, "0000", "0100", "flags word cleared to 1"),
    ("C11", 0x2E19E8F, "2e", "2f", "proposer success tag"),
    ("C12", 0x2E19FE0, "0f93", "0f97", "setae->seta for the returned flag"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = [a[0] for a, b in zip(base, advance_table(img, patches)) if a != b]
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    return rows


def static_facts(img):
    rows = []
    for start in (ADVANCE, *sorted(EXECUTED)):
        s, e = img.exact_fde(start)
        body = img.blob[img.offset(s):img.offset(e)]
        rows.append(("fde", f"{s:#x}", f"{e:#x}", str(e - s), hashlib.sha256(body).hexdigest()))
    require(img.fde(ADVANCE)[1] == ADVANCE_END, "advance extent")
    rel = img.relative()
    for slot, target in sorted(SLOTS.items()):
        require(rel.get(slot) == target, f"slot {slot:#x}")
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    require(MEMCPY_SLOT not in rel, "memcpy slot is an import")
    pacing = struct.unpack_from("<d", img.blob, img.offset(PACING_F64))[0]
    rows.append(("f64", f"{PACING_F64:#x}", repr(pacing), "-", "-"))
    rows.append(("fallback", f"{FALLBACK_TIME:#x}", img.blob[img.offset(FALLBACK_TIME):img.offset(FALLBACK_TIME) + 12].hex(),
                 "-", "-"))
    return rows


FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "advance.tsv": COLUMNS,
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_vectors", "vector_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img):
    LOCAL_SITES.clear()
    with local_forms():
        table = advance_table(img)
        for row in table:
            require(row[COLUMNS.index("al")] != "halt", f"{row[0]} halted: {row[-1]}")
        local = [("local_decode", f"{va:#x}", raw, f"{op}/{width}", f"{a} {b}")
                 for va, (raw, op, width, a, b) in sorted(LOCAL_SITES.items())]
        controls = control_table(img, table)
    return {"facts.tsv": render(FILES["facts.tsv"], static_facts(img) + local),
            "advance.tsv": render(FILES["advance.tsv"], table),
            "controls.tsv": render(FILES["controls.tsv"], controls)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    texts = derive(x.load_image())
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"advance vectors {len(texts['advance.tsv'].splitlines()) - 1}; controls "
          f"{len(texts['controls.tsv'].splitlines()) - 1} detected")
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
