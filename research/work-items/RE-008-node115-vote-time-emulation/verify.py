#!/usr/bin/env python3
"""RE-008 #3926: emulate the node #115 vote path 0x2e07a00 over exact time vectors.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets the bytes of 0x2e07a00
and of the helpers listed in EXECUTED (the drift helper 0x1567ba0 with chrono's
signed_duration_since 0x162a290, the time addition 0x1570f30 with its three helpers, the
vote data builder 0x59608b0, the block clone 0x2e32e60, the ancestor walk 0x2e20b00, the
signed vote wrapper 0x2786530 and the queue push 0x2e223f0). Every other callee is a
recording stub. The state starts from the constructor values of 0x2e1b6b0: earliest vote
time (+0xb90) and clock (+0xb9c) at 1970-01-01 00:00:00 (0xf6401a, 0, 0) unless a vector
overrides them. The default mode re-derives facts.tsv, vote.tsv and controls.tsv and fails
on any difference; --write regenerates them.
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

VOTE, VOTE_END = 0x2E07A00, 0x2E08745
HASH, ANCESTORS, CLONE, SIGNED_VOTE, PUSH = 0x57E8D40, 0x2E20B00, 0x2E32E60, 0x2786530, 0x2E223F0
DROP_SET, DROP_JUSTIFICATION, DROP_ERROR = 0x246FA80, 0x2DFC290, 0x2DFA490
DRIFT_CMP = 0x2E0849C  # ucomisd .rodata 0x459518, xmm0
SLOTS = {  # slot -> R_X86_64_RELATIVE target
    0x64E1278: 0x1567BA0,  # |block time - clock| as f64 seconds (executed)
    0x64E0FC0: 0x162A290,  # NaiveDateTime::signed_duration_since (executed)
    0x64E1018: 0x1570F30,  # packed date-time + f64 seconds (executed)
    0x64E0F70: 0x15ED960,  # f64 seconds -> duration (executed)
    0x64E0F78: 0x162A9A0,  # time of day + duration (executed)
    0x64E0AA0: 0x16290D0,  # date + days (executed)
    0x64E86E0: 0x59608B0,  # vote data from (address, block) (executed)
    0x64E64B0: 0x595E5C0,  # stake set for a round
    0x64E86E8: 0x4D3E310,  # membership in a stake set
    0x64E86F0: 0x595CB30,  # proposer for (round, set round)
    0x64E1390: 0x1588750,  # sign the vote hash
    0x64E0B20: 0x1560A40,  # lazy static read on the membership and timeout exits
    0x64E86D8: 0x59631F0,  # outbound queue growth
    0x64DF4A0: 0x635DE30,  # free
    0x64DF480: 0x6355830,  # alloc
    0x64DF848: 0x1681E40,  # panic in 0x162a290
    0x64DF830: 0x1680C10,  # overflow panic
}
EXECUTED = frozenset({0x1567BA0, 0x162A290, 0x1570F30, 0x15ED960, 0x162A9A0, 0x16290D0, 0x59608B0,
                      ANCESTORS, CLONE, SIGNED_VOTE, PUSH})
MEMCPY_SLOT = 0x64DF508  # imported symbol, no RELATIVE record
MEMCPY_MARK = x.MARK_BASE + 0x500
DRIFT_LIMIT, PACING_F64, NANOS_F64, ABS_MASK = 0x459518, 0x459038, 0x458D50, 0x450180
YEAR_DELTAS, FALLBACK_TIME = 0x46BCAA, 0x4679D0
NONE_QC = 0x8000000000000001  # justification tag of a QC block (+0x18) and empty extra QC (+0xa8)
TREE = 0x8000000000000000  # signature collection tag of an empty tree form
U64 = (1 << 64) - 1

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
RING = x.HEAP_BASE + 0x20000
QUEUE = x.HEAP_BASE + 0x30000
STAKE_SET = x.HEAP_BASE + 0x38000
QUEUE_CAP = 4
SELF = bytes(range(0x31, 0x31 + 20))
OTHER = bytes(range(0x61, 0x61 + 20))
BLOCK_KEY = bytes([0x4B]) * 32

EPOCH = 0xF6401A  # 1970-01-01 as year << 13 | ordinal << 4 | flags
D_2026_12_16 = 2026 << 13 | 350 << 4 | 0o12
D_2026_12_17 = 2026 << 13 | 351 << 4 | 0o12
D_2026_12_31 = 2026 << 13 | 365 << 4 | 0o12
D_2027_01_01 = 2027 << 13 | 1 << 4 | 0o13
D_MAX = 262142 << 13 | 365 << 4 | 0o16
D_2024_12_31 = 2024 << 13 | 366 << 4 | 0o06
D_2025_01_01 = 2025 << 13 | 1 << 4 | 0o11
D_2100_12_31 = 2100 << 13 | 365 << 4 | 0o13
D_2101_01_01 = 2101 << 13 | 1 << 4 | 0o14
D_2400_01_01 = 2400 << 13 | 1 << 4 | 0o04
D_YEAR_M1 = (-1 << 13) | 1 << 4 | 0o13  # -0001-01-01: negative as i32
T0 = (D_2026_12_16, 100, 0)  # 2026-12-16 00:01:40


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


# Local decodes. The shared decoder (tools/x86_115.py, digest pinned by
# RE-003-shared-x86-interpreter-115) stops at `shld r/m64, r64, cl` (48 0f a5, in 0x15ed960),
# which is re-decoded as the modelled 0f ad form and turned into a left shift, as the advance
# packet does, and at `movmskps r32, xmm` (0f 50 /r, register form, in 0x2e20b00), which is
# decoded here and executed by LocalMachine.step (the sign bit of each 32-bit lane). The
# shared machine also refuses to execute the 32-bit form of cvtsi2sd (f2 0f 2a /r without
# REX.W) at 0x1567bcd; LocalMachine.step converts the sign-extended low dword there.
LOCAL_SITES = {}
CVT32_SITES = {0x1567BCD}


def decode_local_forms(read, va):
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    rex = raw[0] if 0x40 <= raw[0] <= 0x4F else 0
    p = 1 if rex else 0
    if raw[p] == 0x0F and raw[p + 1] == 0x50 and raw[p + 2] >> 6 == 3 and rex in (0, 0x40, 0x41, 0x44, 0x45):
        reg = (raw[p + 2] >> 3 & 7) | (rex >> 2 & 1) << 3
        rm = (raw[p + 2] & 7) | (rex & 1) << 3
        row = x.Insn(va, p + 3, "movmskps", ("r", reg), ("x", rm), 4)
        LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, row.width, repr(row.a), repr(row.b))
        return row
    if not (rex == 0x48 and raw[p] == 0x0F and raw[p + 1] == 0xA5):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    require(row.op == "shrd" and row.target is None, "shld by cl")
    row.op = "shld"
    LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, row.width, repr(row.a), repr(row.b))
    return row


SHARED_DECODE = x.decode


class local_forms:
    def __enter__(self):
        x.decode = decode_local_forms

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


class LocalMachine(x.Machine):
    def step(self, row):
        if row.va == DRIFT_CMP:
            self.drift_bits = self.xmm[0] & x.MASK[8]
        if row.op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum((value >> (32 * lane + 31) & 1) << lane for lane in range(4)))
            return row.next
        if row.va in CVT32_SITES:
            raw = bytes(self.read_code(row.va, row.size))
            require(raw[:3] == b"\xf2\x0f\x2a" and raw[3] >> 6 == 3, "32-bit cvtsi2sd form")
            src, dst = raw[3] & 7, raw[3] >> 3 & 7
            value = self.regs[src] & 0xFFFFFFFF
            value -= (1 << 32) if value & 0x80000000 else 0
            self.set_low(dst, x.to_bits(float(value)))
            LOCAL_SITES[row.va] = (raw.hex(), "cvtsi2sd", 4, f"x{dst}", f"r{src}")
            return row.next
        return super().step(row)


class Run:
    def __init__(self, img, case, patches=None):
        self.img, self.case, self.events = img, case, []
        m = LocalMachine(img, patches)
        m.drift_bits = None
        m.real = EXECUTED
        for slot, target in SLOTS.items():
            m.memory.statics[slot] = target
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.calls[HASH] = self.on_hash
        m.calls[DROP_SET] = lambda cpu: self.events.append(("drop_set",))
        m.calls[DROP_JUSTIFICATION] = lambda cpu: self.events.append(("drop_justification",))
        m.calls[DROP_ERROR] = lambda cpu: self.events.append(("drop_error", cpu.memory.read(cpu.regs[x.RDI], 1)))
        m.slots[0x595E5C0] = self.on_stake
        m.slots[0x4D3E310] = self.on_member
        m.slots[0x595CB30] = self.on_proposer
        m.slots[0x1588750] = self.on_sign
        m.slots[0x1560A40] = lambda cpu: self.events.append(("lazy",))
        m.slots[0x635DE30] = lambda cpu: self.events.append(("free", cpu.regs[x.RSI]))
        m.slots[MEMCPY_MARK] = self.on_memcpy
        for target in (0x59631F0, 0x6355830, 0x1681E40, 0x1680C10):
            m.slots[target] = self.on_unexpected
        for target in (0x2E20050, 0x2E1F740):
            m.calls[target] = self.on_unexpected
        m.memory.reset()
        self.m = m

    def on_unexpected(self, cpu):
        raise x.Panicked("unexpected callee")

    def on_hash(self, cpu):
        r, mem = cpu.regs, cpu.memory
        tag = mem.read(r[x.RSI], 8)
        require(tag in (0, 1), "hash input tag")
        self.events.append(("hash", tag))
        mem.put_bytes(r[x.RDI], bytes([0xB0 | tag]) * 32)

    def on_stake(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "stake schedule pointer")
        self.events.append(("stake", r[x.RDX]))
        if self.case["stake"]:
            mem.write(r[x.RDI], 1, 0x2E)
            mem.write(r[x.RDI] + 8, 8, STAKE_SET)
        else:
            mem.write(r[x.RDI], 1, 0x28)
            mem.write(r[x.RDI] + 8, 8, r[x.RDX])

    def on_member(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STAKE_SET and mem.bytes_at(r[x.RSI], 20) == SELF, "membership arguments")
        self.events.append(("member",))
        cpu.regs[x.RAX] = int(self.case["member"])

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        self.events.append(("proposer", r[x.RDX], r[x.RCX]))
        answer = self.case["proposer"]
        if answer in ("self", "other"):
            mem.write(r[x.RDI], 1, 0x2E)
            mem.put_bytes(r[x.RDI] + 1, SELF if answer == "self" else OTHER)
        else:
            mem.write(r[x.RDI], 1, 0x13)

    def on_sign(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xAF8 and mem.bytes_at(r[x.RDX], 32) == bytes([0xB1]) * 32, "sign arguments")
        self.events.append(("sign",))
        mem.put_bytes(r[x.RDI], bytes([0x5A]) * 0x48)

    def on_memcpy(self, cpu):
        r, mem = cpu.regs, cpu.memory
        mem.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]


def cases():
    """cur/voted/committed/zero: state+0xae0/+0xae8/+0x380/+0x388; min/clock: packed
    (date, second, nanosecond) at +0xb90/+0xb9c; pacing: byte +0xbd4; qc: (round, f38, f40)
    of the block's QC; parent: zero or nonzero parent hash; time: packed block time at block
    +0x110; stake/member/timed_out/proposer: stub answers and the byte at +0x8d0."""
    epoch = (EPOCH, 0, 0)
    base = dict(cur=10, voted=9, committed=8, zero=8, min=epoch, clock=T0, pacing=1,
                qc=(9, 8, 7), time=T0, stake=True, member=True, timed_out=0, proposer="other")
    rows = [
        # Constructor state: both times at the epoch; the block is one second later.
        ("V01", dict(clock=epoch, time=(EPOCH, 1, 0))),
        ("V02", dict(clock=epoch, time=(EPOCH, 1, 0), pacing=0)),
        # Pacing gate: clock against the earliest vote time, field by field.
        ("V03", dict(min=(D_2026_12_16, 100, 1))),
        ("V04", dict(min=(D_2026_12_16, 101, 0))),
        ("V05", dict(min=(D_2026_12_17, 0, 0))),
        ("V06", dict(min=T0)),
        ("V07", dict(min=(D_2026_12_16, 99, 999_999_999))),
        ("V08", dict(min=(D_YEAR_M1, 86_399, 999_999_999))),
        ("V09", dict(min=(D_2026_12_16, 100, 1_500_000_000), clock=(D_2026_12_16, 100, 1_200_000_000),
                     time=(D_2026_12_16, 101, 0))),
        ("V10", dict(min=(D_2026_12_16, 0x8000_0000, 0))),
        # Round gates and the candidate search.
        ("V11", dict(voted=10)),
        ("V12", dict(voted=11)),
        ("V13", dict(committed=10, zero=10)),
        ("V14", dict(qc=(10, 9, 8))),
        # Genesis parent: the block must be later than 1970-01-01 00:00:00.
        ("V15", dict(clock=epoch, time=epoch)),
        ("V16", dict(clock=epoch, time=(EPOCH, 0, 1))),
        ("V17", dict(zero=7)),
        # Stake, membership, timeout flag.
        ("V18", dict(stake=False)),
        ("V19", dict(member=False)),
        ("V20", dict(timed_out=1)),
        # Absolute drift against .rodata 0x459518 (3.5): both directions, both boundaries.
        ("V21", dict(time=(D_2026_12_16, 103, 500_000_000))),
        ("V22", dict(time=(D_2026_12_16, 103, 500_000_001))),
        ("V23", dict(time=(D_2026_12_16, 96, 500_000_000))),
        ("V24", dict(time=(D_2026_12_16, 96, 499_999_999))),
        ("V25", dict(clock=(D_2026_12_16, 86_398, 500_000_000), time=(D_2026_12_17, 2, 0))),
        ("V26", dict(clock=(D_2026_12_16, 86_398, 500_000_000), time=(D_2026_12_17, 2, 1))),
        ("V27", dict(clock=(D_2026_12_31, 86_399, 0), time=(D_2027_01_01, 2, 500_000_000))),
        ("V28", dict(clock=(D_2026_12_31, 86_399, 0), time=(D_2027_01_01, 2, 500_000_001))),
        ("V29", dict(clock=(D_2026_12_17, 100, 0))),
        ("V30", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 63, 0))),
        ("V31", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 63, 1))),
        ("V32", dict(clock=(D_2026_12_16, 86_399, 1_500_000_000), time=(D_2026_12_17, 3, 0))),
        ("V33", dict(clock=(D_2026_12_16, 86_399, 1_500_000_000), time=(D_2026_12_17, 4, 1))),
        # Earliest vote time written after the vote: pacing off, day roll, leap second, MAX.
        ("V34", dict(pacing=0)),
        ("V35", dict(clock=(D_2026_12_16, 86_399, 990_000_000), time=(D_2026_12_16, 86_399, 0))),
        ("V36", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 59, 0))),
        ("V37", dict(clock=(D_2026_12_16, 59, 1_960_000_000), time=(D_2026_12_16, 59, 0))),
        ("V38", dict(clock=(D_MAX, 86_399, 990_000_000), time=(D_MAX, 86_399, 0))),
        # Next leader and set rounds; proposer failure.
        ("V39", dict(qc=(9, 3, 7))),
        ("V40", dict(cur=U64, voted=5, qc=(U64 - 1, U64 - 2, 0))),
        ("V41", dict(proposer="error")),
        ("V42", dict(proposer="self")),
        # Day counts through the leap-day table 0x46bcaa and 400-year floor division: the
        # end of the leap year 2024 and of the common year 2100, 1970 to 2400, year -1.
        ("V43", dict(clock=(D_2025_01_01, 0, 0), time=(D_2024_12_31, 0, 0))),
        ("V44", dict(clock=(D_2101_01_01, 0, 0), time=(D_2100_12_31, 0, 0))),
        ("V45", dict(clock=(D_2400_01_01, 0, 0), time=(EPOCH, 0, 1))),
        ("V46", dict(min=(D_YEAR_M1, 0, 0), clock=(D_YEAR_M1, 0, 0), time=(EPOCH, 0, 1))),
    ]
    return [(ident, {**base, **over}) for ident, over in rows]


def put_time(mem, at, t):
    mem.write(at, 4, t[0])
    mem.write(at + 4, 4, t[1])
    mem.write(at + 8, 4, t[2])


def get_time(mem, at):
    date = mem.read(at, 4)
    return (date - (1 << 32) if date & 0x80000000 else date, mem.read(at + 4, 4), mem.read(at + 8, 4))


def fmt_time(t):
    return "%#x:%d:%d" % (t[0] & 0xFFFFFFFF, t[1], t[2])


def setup(run):
    c, mem = run.case, run.m.memory
    w = mem.write
    w(STATE + 0xAE0, 8, c["cur"])
    w(STATE + 0xAE8, 8, c["voted"])
    w(STATE + 0x380, 8, c["committed"])
    w(STATE + 0x388, 8, c["zero"])
    put_time(mem, STATE + 0xB90, c["min"])
    put_time(mem, STATE + 0xB9C, c["clock"])
    w(STATE + 0xBD4, 1, c["pacing"])
    w(STATE + 0x8D0, 1, c["timed_out"])
    mem.put_bytes(STATE + 0xBC0, SELF)
    # Pending blocks at +0x2c0 in the ring form: capacity, buffer, head, length.
    w(STATE + 0x2C0, 8, 2)
    w(STATE + 0x2C8, 8, RING)
    w(STATE + 0x2D0, 8, 0)
    w(STATE + 0x2D8, 8, 1)
    # Outbound queue at +0x3c0: capacity, buffer, length.
    w(STATE + 0x3C0, 8, QUEUE_CAP)
    w(STATE + 0x3C8, 8, QUEUE)
    w(STATE + 0x3D0, 8, 0)
    # One 0x198-byte ring element: 32-byte key, then the block. No transactions; a QC
    # justification whose signature collection is an empty tree.
    mem.put_bytes(RING, BLOCK_KEY)
    block = RING + 0x20
    w(block + 0x00, 8, 0)
    w(block + 0x08, 8, 1)
    w(block + 0x10, 8, 0)
    w(block + 0x18, 8, NONE_QC)
    qc = block + 0x20
    w(qc + 0x00, 8, TREE)
    w(qc + 0x08, 8, 0)
    w(qc + 0x10, 8, 0)
    w(qc + 0x18, 8, 0)
    mem.put_bytes(qc + 0x20, bytes(range(0xC0, 0xD0)))
    w(qc + 0x30, 8, c["qc"][0])
    w(qc + 0x38, 8, c["qc"][1])
    w(qc + 0x40, 8, c["qc"][2])
    mem.put_bytes(qc + 0x48, bytes(32) if c.get("parent", "zero") == "zero" else bytes([0x77]) * 32)
    w(block + 0xA8, 8, NONE_QC)
    put_time(mem, block + 0x110, c["time"])
    mem.put_bytes(block + 0x11C, bytes(range(0xE0, 0xF4)))


def run_case(img, ident, case, patches=None):
    run = Run(img, case, patches)
    setup(run)
    mem = run.m.memory
    before = mem.bytes_at(STATE, STATE_SIZE)
    run.m.run(VOTE, {x.RDI: STATE})
    after = mem.bytes_at(STATE, STATE_SIZE)
    tracked = {"voted": (0xAE8, 8), "min": (0xB90, 12), "queue_len": (0x3D0, 8)}
    covered = set()
    out = {}
    for name, (off, size) in tracked.items():
        covered.update(range(off, off + size))
        out[name] = after[off:off + size] != before[off:off + size]
    stray = [i for i in range(STATE_SIZE) if before[i] != after[i] and i not in covered]
    require(not stray, f"{ident}: untracked state writes at {[hex(i) for i in stray[:4]]}")
    out["voted"] = str(mem.read(STATE + 0xAE8, 8)) if out["voted"] else "="
    out["min"] = fmt_time(get_time(mem, STATE + 0xB90)) if out["min"] else "="
    qlen = mem.read(STATE + 0x3D0, 8)
    if qlen:
        require(qlen == 1, f"{ident}: queue length {qlen}")
        msg = QUEUE
        require(mem.read(msg, 8) == NONE_QC, f"{ident}: message tag")
        vote = msg + 8
        voter = mem.bytes_at(vote + 0x48, 20)
        recipient = mem.bytes_at(msg + 0xB0, 20)
        out["message"] = "vote:%d:%d:%d:%s:%s:%s" % (
            mem.read(vote + 0x30, 8), mem.read(vote + 0x38, 8), mem.read(vote + 0x40, 8),
            mem.bytes_at(vote, 32)[:1].hex(), "self" if voter == SELF else voter.hex(),
            "self" if recipient == SELF else "other" if recipient == OTHER else recipient.hex())
    else:
        out["message"] = "-"
    out["drift"] = "-" if run.m.drift_bits is None else repr(x.to_float(run.m.drift_bits))
    out["exit"] = classify(run.m.seen)
    out["events"] = run.events
    return out


EXITS = [  # (label, first address that the path must reach, first address it must not reach)
    ("pacing", VOTE, 0x2E07A51),
    ("voted", 0x2E07A67, 0x2E07A7B),
    ("committed", 0x2E07A7B, 0x2E07A88),
    ("no_block", 0x2E07A88, 0x2E07D0A),
    ("time_order", 0x2E07D0A, 0x2E07F5D),
    ("ancestors", 0x2E0808B, 0x2E0809A),
    ("stake", 0x2E0840D, 0x2E08421),
    ("member", 0x2E0844F, 0x2E0845D),
    ("timed_out", 0x2E0845D, 0x2E0846A),
    ("drift", DRIFT_CMP, 0x2E084AA),
    ("proposer", 0x2E08507, 0x2E0851B),
    ("vote", 0x2E0851B, 0x2E08058 + 0x10000000),
]


def classify(seen):
    for label, reached, missed in EXITS:
        if reached in seen and missed not in seen:
            return label
    raise Mismatch("unclassified exit")


def describe(out):
    effects = []
    for ev in out["events"]:
        effects.append(":".join(str(v) for v in ev))
    return {"exit": out["exit"], "voted_out": out["voted"], "min_out": out["min"], "drift": out["drift"],
            "message": out["message"], "effects": ";".join(effects) or "-"}


COLUMNS = ("id", "cur", "voted", "committed", "zero", "min", "clock", "pacing", "qc", "time", "stake",
           "member", "timed_out", "proposer",
           "exit", "voted_out", "min_out", "drift", "message", "effects")


def vote_table(img, patches=None):
    rows = []
    for ident, c in cases():
        head = (ident, str(c["cur"]), str(c["voted"]), str(c["committed"]), str(c["zero"]), fmt_time(c["min"]),
                fmt_time(c["clock"]), str(c["pacing"]), "%d:%d:%d" % c["qc"], fmt_time(c["time"]),
                "ok" if c["stake"] else "err", str(int(c["member"])), str(c["timed_out"]), c["proposer"])
        try:
            fields = describe(run_case(img, ident, c, patches))
            rows.append(head + tuple(fields[k] for k in COLUMNS[len(head):]))
        except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as exc:
            rows.append(head + ("halt",) + ("-",) * (len(COLUMNS) - len(head) - 2)
                        + (type(exc).__name__ + ":" + str(exc)[:60].replace(" ", "_"),))
    return rows


CONTROLS = [
    ("C01", 0x2E07A20, "0f9c", "0f92", "setl->setb: unsigned date comparison in the pacing gate"),
    ("C02", 0x2E07A31, "0f92", "0f9c", "setb->setl: signed second comparison in the pacing gate"),
    ("C03", 0x2E07A42, "73", "77", "jae->ja: an equal clock no longer passes the pacing gate"),
    ("C04", 0x2E07A75, "0f86", "0f82", "jbe->jb: a current round equal to the last voted round passes"),
    ("C05", 0x2E07F2F, "77", "73", "ja->jae: a block at the genesis parent time passes"),
    ("C06", 0x2E084A4, "0f87", "0f83", "ja->jae: a drift of exactly 3.5 s is rejected"),
    ("C07", 0x2E0854D, "0f85", "0f84", "pacing byte sense inverted for the earliest vote time"),
    ("C08", 0x2E08463, "00", "01", "timeout byte compared with 1"),
    ("C09", 0x2E084E8, "02", "01", "next leader round is the QC round plus 1"),
    ("C10", 0x1567BFC, "7c", "7d", "jl->jge: every finite drift becomes 0.0"),
    ("C11", 0x162A37B, "01", "00", "no forward leap-second adjustment in 0x162a290"),
    ("C12", 0x162A2E3, "c3", "c4", "leap-day table at 0x46bcaa read one entry later"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = [a[0] for a, b in zip(base, vote_table(img, patches)) if a != b]
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    return rows


def static_facts(img):
    rows = []
    for start in (VOTE, *sorted(EXECUTED)):
        s, e = img.exact_fde(start)
        body = img.blob[img.offset(s):img.offset(e)]
        rows.append(("fde", f"{s:#x}", f"{e:#x}", str(e - s), hashlib.sha256(body).hexdigest()))
    require(img.fde(VOTE)[1] == VOTE_END, "vote extent")
    rel = img.relative()
    for slot, target in sorted(SLOTS.items()):
        require(rel.get(slot) == target, f"slot {slot:#x}")
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    require(MEMCPY_SLOT not in rel, "memcpy slot is an import")
    for va in (DRIFT_LIMIT, PACING_F64, NANOS_F64):
        raw = img.blob[img.offset(va):img.offset(va) + 8]
        rows.append(("f64", f"{va:#x}", repr(struct.unpack("<d", raw)[0]), raw.hex(), "-"))
    rows.append(("mask", f"{ABS_MASK:#x}", img.blob[img.offset(ABS_MASK):img.offset(ABS_MASK) + 16].hex(), "-", "-"))
    table = img.blob[img.offset(YEAR_DELTAS):img.offset(YEAR_DELTAS) + 401]
    formula = bytes((y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400 for y in range(401))
    require(table == formula, "year delta table")
    rows.append(("year_deltas", f"{YEAR_DELTAS:#x}", "401", hashlib.sha256(table).hexdigest(),
                 "(y+3)/4-(y+99)/100+(y+399)/400"))
    rows.append(("fallback", f"{FALLBACK_TIME:#x}",
                 img.blob[img.offset(FALLBACK_TIME):img.offset(FALLBACK_TIME) + 12].hex(), "-", "-"))
    return rows


FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "vote.tsv": COLUMNS,
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_vectors", "vector_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img, with_controls=True):
    LOCAL_SITES.clear()
    with local_forms():
        table = vote_table(img)
        for row in table:
            require(row[COLUMNS.index("exit")] != "halt", f"{row[0]} halted: {row[-1]}")
        local = [("local_decode", f"{va:#x}", raw, f"{op}/{width}", f"{a} {b}")
                 for va, (raw, op, width, a, b) in sorted(LOCAL_SITES.items())]
        controls = control_table(img, table) if with_controls else []
    return {"facts.tsv": render(FILES["facts.tsv"], static_facts(img) + local),
            "vote.tsv": render(FILES["vote.tsv"], table),
            "controls.tsv": render(FILES["controls.tsv"], controls)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--print", action="store_true", help="print the vote table only")
    args = ap.parse_args()
    img = x.load_image()
    if args.print:
        with local_forms():
            for row in vote_table(img):
                print("\t".join(row))
        return 0
    texts = derive(img)
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"vote vectors {len(texts['vote.tsv'].splitlines()) - 1}; controls "
          f"{len(texts['controls.tsv'].splitlines()) - 1} detected")
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
