#!/usr/bin/env python3
"""RE-008 #3926: multi-step consensus traces on node #115 bytes.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets its
instruction bytes. One interpreter memory carries one consensus state through
every step of a trace, so each step starts from the bytes the previous step
left. Executed as target code: the QC consumer 0x2e08750, the certified-hash
check 0x2e1fe30, the ring search 0x24c5f50, the FIFO upsert 0x2cacdb0 with its
map helpers, round advancement 0x2e19920 with its three date helpers, and the
local timeout 0x2e154e0. Stubs stand in for the allocator, memcpy, the conflict
diagnostic, proposer selection, the round event sink, the counter, timers, the
clock, timeout signing, TC clone/drop and the signature-map drop step.

The default mode re-derives facts.tsv, trace.tsv and controls.tsv and fails on
any difference; --write regenerates them.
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

U64 = (1 << 64) - 1
NICHE = 1 << 63
NONE_TAG = NICHE | 1
LIMIT = 0x186A0  # constructor 0x2e1b6b0 at 0x2e1c11d (RE-008-node115-certified-fifo-emulation)

PROCESS_QC, RECORD, SEARCH, UPSERT = 0x2E08750, 0x2E1FE30, 0x24C5F50, 0x2CACDB0
ADVANCE, LOCAL_TIMEOUT = 0x2E19920, 0x2E154E0
DATE_HELPERS = (0x15ED960, 0x162A9A0, 0x16290D0)
FIFO_HELPERS = (0x2DB9A40, 0x24BD820, 0x2DCB4B0, 0x24DEE50, 0x26D4800, 0x1C80650, 0x243DA90, 0x1D5EC30,
                0x1D595D0, 0x2380870, 0x2444FA0, 0x23B9860, 0x2347BA0, 0x1CE9D70, 0x4F44D30, 0x4FA47B0,
                0x1CBBA40, 0x1CCEC40, 0x1CC54F0, 0x58002B0, 0x5962380, 0x58007D0, 0x5962770, 0x5963650)
ENTRIES = (PROCESS_QC, ADVANCE, LOCAL_TIMEOUT)
REAL = frozenset((PROCESS_QC, RECORD, SEARCH, UPSERT, ADVANCE, LOCAL_TIMEOUT) + DATE_HELPERS + FIFO_HELPERS)

# Direct-call stubs.
DYING_NEXT, DROP_TC, DROP_TIMEOUTS, NOW = 0x2448AA0, 0x2DF8F70, 0x2DFBD90, 0x5C842E0
SIGN_TIMEOUT, CLONE_TC = 0x2786260, 0x2E30150
# RELATIVE slots read by the executed code (slot -> expected target).
SLOTS = {
    0x64E0B18: 0x150B310,  # conflict diagnostic
    0x64E87E0: 0x457CEE0, 0x64E87E8: 0x5BB78F0,  # formatter functions passed to it
    0x64DF4A0: 0x635DE30,  # free
    0x64E86F0: 0x595CB30,  # proposer for (schedule, round, history round)
    0x64E7508: 0x4ECA000,  # round event sink
    0x64E5B78: 0x57E7100,  # counter under the lock at [state+0xad8]
    0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0,  # executed date helpers
    0x64E0840: 0x5CF1FC0,  # timer reset
    0x64DF830: 0x1680C10,  # panic
    0x64E01F8: 0x5BB59D0, 0x64E0F38: 0x5BB5650,  # lock slow paths
}
FIFO_SLOTS = (0x64DF480, 0x64DF488, 0x64DF490, 0x64DF498, 0x64DF4C0, 0x64DF580, 0x64DF588, 0x64DF590,
              0x64DF6B8, 0x64DF730, 0x64DF770, 0x64E59A8, 0x64E5DF0, 0x64E5F58, 0x64E6AB8, 0x64EBF28,
              0x64DF570)
GROW_SLOT = 0x64E86D8  # outbound Vec growth in 0x2e154e0 (never reached: capacity is ample)
MALLOC, REALLOC, FREE, LOG = 0x6355830, 0x635A7A0, 0x635DE30, 0x150B310
MEMCPY_SLOT, MEMMOVE_SLOT = 0x64DF508, 0x64DF568
MEMCPY_MARK, MEMMOVE_MARK = x.MARK_BASE + 0x508, x.MARK_BASE + 0x568
UNEXPECTED = (0x1680C10, 0x5BB59D0, 0x5BB5650)

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
OBJ, FIFO = STATE + 0xB8, STATE + 0x158
QCBUF = x.HEAP_BASE + 0x20000
TCBUF = x.HEAP_BASE + 0x2F000
METRIC_LOCK, CELL_LOCK = x.HEAP_BASE + 0x30000, x.HEAP_BASE + 0x31000
TIMER_PRIMARY, TIMER_LEADER = x.HEAP_BASE + 0x32000, x.HEAP_BASE + 0x33000
OUTBUF, OUTCAP = x.HEAP_BASE + 0x40000, 64
ARENA, ARENA_END = x.HEAP_BASE + 0x100000, x.HEAP_BASE + x.HEAP_SIZE

SELF = bytes(range(0x31, 0x31 + 20))
OTHER = bytes([0x61] * 20)
NOW_SECS, NOW_NANOS = 5000, 250_000_000
EPOCH = (0xF6401A, 0, 0)  # constructor value of +0xb90 and +0xb9c (1970-01-01 00:00:00)
DATE_2026_12_16 = 2026 << 13 | 350 << 4 | 0o12

# Named state fields; a write outside them fails the run.
FIELDS = {
    "outbound": (0x3C0, 0x18), "fifo": (0x158, 0x50), "highest_qc": (0x720, 0x68), "timeouts": (0x818, 0x20),
    "last_tc": (0x838, 0x90), "counter": (0x8C8, 8), "flags": (0x8D0, 2), "primary": (0xAA0, 1),
    "leader": (0xAC0, 1), "round": (0xAE0, 8), "min_vote": (0xB90, 12),
}


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def h(label):
    """32-byte stand-in block hash; every byte depends on the label (mirrored in the Rust test)."""
    raw = label.encode()
    return bytes(((i * 0x1D) ^ raw[i % len(raw)]) & 0xFF for i in range(32))


def qc_record(round_, label):
    """0x68-byte QC as 0x2e08750 reads it: empty tree signature map (+0x00..+0x20), words at
    +0x20/+0x28, round +0x30, +0x38, the history word +0x40 read by 0x2e19920 through
    state+0x760, and the block hash +0x48."""
    return struct.pack("<4Q", NICHE, 0, 0, 0) + struct.pack("<5Q", 0x51, 0x52, round_, 0x53, 1000 + round_) + h(label)


def tc_record(round_):
    return struct.pack("<QQQ", 3, 0, 0) + struct.pack("<Q", round_) + bytes(range(0x70))


def leader(round_):
    """Proposer schedule of the stub: this node leads every third round."""
    return round_ % 3 == 0


# ---------------------------------------------------------------- local decoding (as in
# RE-008-node115-advance-round-emulation): the shared decoder stops at `lock cmpxchg r/m8, r8`
# and `shld r/m64, r64, cl`; both are re-decoded from the forms it models.
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local_forms(read, va):
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    lock = raw[0] == 0xF0
    p = 1 if lock else 0
    rex = raw[p] if 0x40 <= raw[p] <= 0x4F else 0
    p += 1 if rex else 0
    byte_cmpxchg = raw[p + 1] == 0xB0 and lock and rex in (0, 0x41)
    shld_cl = raw[p + 1] == 0xA5 and not lock and rex == 0x48
    if raw[p] != 0x0F or not (byte_cmpxchg or shld_cl):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xB1 if raw[p + 1] == 0xB0 else 0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    if raw[p + 1] == 0xB0:
        require(row.op == "cmpxchg" and row.b[0] == "r" and row.b[1] < 4, "byte cmpxchg register")
        row.width = 1
    else:
        require(row.op == "shrd" and row.target is None, "shld by cl")
        row.op = "shld"
    LOCAL_SITES[va] = raw[:row.size].hex()
    return row


class local_forms:
    def __enter__(self):
        x.decode = decode_local_forms

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


# ---------------------------------------------------------------- machine

class Trace:
    def __init__(self, img, patches=None):
        self.img = img
        self.events = []
        self.sizes = {}
        self.brk = ARENA
        self.labels = {}
        m = x.Machine(img, patches)
        m.step_limit = 3_000_000
        m.real = REAL
        rel = img.relative()
        for slot, target in SLOTS.items():
            require(rel.get(slot) == target, f"slot {slot:#x}")
            m.memory.statics[slot] = target
        for slot in FIFO_SLOTS + (GROW_SLOT,):
            m.memory.statics[slot] = rel[slot]
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.memory.statics[MEMMOVE_SLOT] = MEMMOVE_MARK
        m.calls[DYING_NEXT] = self.on_dying_next
        m.calls[DROP_TC] = lambda cpu: self.events.append(("drop_tc",))
        m.calls[DROP_TIMEOUTS] = lambda cpu: self.events.append(("drop_timeouts",))
        m.calls[NOW] = self.on_now
        m.calls[SIGN_TIMEOUT] = self.on_sign
        m.calls[CLONE_TC] = self.on_clone_tc
        m.slots[0x595CB30] = self.on_proposer
        m.slots[0x4ECA000] = self.on_event
        m.slots[0x57E7100] = self.on_counter
        m.slots[0x5CF1FC0] = self.on_timer
        m.slots[FREE] = lambda cpu: self.events.append(("free", cpu.regs[x.RSI]))
        m.slots[MALLOC] = self.on_malloc
        m.slots[REALLOC] = self.on_realloc
        m.slots[LOG] = self.on_log
        m.slots[MEMCPY_MARK] = self.on_copy
        m.slots[MEMMOVE_MARK] = self.on_copy
        for target in UNEXPECTED + (rel[GROW_SLOT],):
            m.slots[target] = self.on_unexpected
        m.memory.reset()
        self.m = m

    # -------------------------------------------------------------- stubs
    def on_unexpected(self, cpu):
        raise x.Panicked("unexpected panic, slow path or growth")

    def take(self, size):
        self.brk = (self.brk + 0xF) & ~0xF
        ptr = self.brk
        self.brk += size
        require(self.brk <= ARENA_END, "arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def on_malloc(self, cpu):
        cpu.regs[x.RAX] = self.take(cpu.regs[x.RDI])

    def on_realloc(self, cpu):
        r = cpu.regs
        old, size = r[x.RDI], r[x.RSI]
        require(old in self.sizes, f"realloc of unknown block {old:#x}")
        new = self.take(size)
        cpu.memory.copy(new, old, min(size, self.sizes[old]))
        cpu.regs[x.RAX] = new

    def on_copy(self, cpu):
        r = cpu.regs
        cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]

    def on_dying_next(self, cpu):
        # Contract stand-in for the B-tree IntoIter step that drops a replaced or rejected
        # QC's signature map. Every QC here carries an empty map (length word 0): None.
        r, mem = cpu.regs, cpu.memory
        require(mem.read(r[x.RSI] + 0x40, 8) == 0, "non-empty signature map")
        mem.write(r[x.RDI], 8, 0)
        self.events.append(("drop_sigs",))

    def on_log(self, cpu):
        r, mem = cpu.regs, cpu.memory
        data = mem.read(r[x.RDX], 8)
        args = mem.read(data + 8, 8)
        round_ = mem.read(mem.read(args + 16, 8), 8)
        incoming = mem.bytes_at(mem.read(args + 32, 8), 32)
        existing = mem.bytes_at(mem.read(args + 48, 8), 32)
        self.events.append(("conflict", round_, self.name(incoming), self.name(existing)))

    def on_now(self, cpu):
        require(cpu.regs[x.RDI] == 1, "clock id")
        cpu.regs[x.RAX] = NOW_SECS
        cpu.regs[x.RDX] = NOW_NANOS
        cpu.keep_rdx = True

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        round_ = r[x.RDX]
        require(r[x.RCX] == mem.read(STATE + 0x760, 8), "history word is state+0x760")
        self.events.append(("proposer", round_, r[x.RCX]))
        mem.write(r[x.RDI], 1, 0x2E)
        mem.put_bytes(r[x.RDI] + 1, SELF if leader(round_) else OTHER)

    def on_event(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STATE + 0x3D8, "event sink")
        ev = r[x.RSI]
        has_tc = mem.read(ev, 1)
        kind = mem.read(ev + 1, 1) if has_tc else "-"
        self.events.append(("event", has_tc, kind, mem.read(ev + 0xA0, 8), mem.read(ev + 0xA8, 8)))

    def on_counter(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == METRIC_LOCK + 0x18 and mem.read(METRIC_LOCK + 0x10, 1) == 1, "counter under lock")
        self.events.append(("counter", r[x.RSI] & 0xFFFFFFFF))

    def on_timer(self, cpu):
        r = cpu.regs
        self.events.append(("timer", {TIMER_PRIMARY: "primary", TIMER_LEADER: "leader"}[r[x.RDI]]))

    def on_sign(self, cpu):
        # 0x2786260 signs the timeout record built at rsp+0x68: high QC copy at +0x00..+0x68
        # (round +0x30, history word +0x40, hash +0x48), the round at +0x78 and the address at +0x80.
        r, mem = cpu.regs, cpu.memory
        rec = r[x.RSI]
        require(r[x.RDX] == STATE + 0xAF8, "signing key pointer")
        require(mem.bytes_at(rec + 0x80, 20) == SELF, "timeout signer address")
        self.events.append(("sign", mem.read(rec + 0x78, 8), mem.read(rec + 0x30, 8),
                            self.name(mem.bytes_at(rec + 0x48, 32)), mem.read(rec + 0x40, 8)))
        mem.put_bytes(r[x.RDI], b"\x99" * 0xE0)

    def on_clone_tc(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x838, "TC clone source")
        mem.copy(r[x.RDI], r[x.RSI], 0x90)
        self.events.append(("clone_tc", mem.read(r[x.RSI] + 0x18, 8)))

    # -------------------------------------------------------------- state
    def name(self, digest):
        return self.labels.get(bytes(digest), digest.hex()[:16])

    def construct(self, limit):
        """Fields of a freshly constructed state that the executed code reads. FIFO, limit
        and both clocks follow the constructor 0x2e1b6b0; the rest are trace inputs."""
        mem = self.m.memory
        w = mem.write
        mem.put_bytes(STATE, bytes(STATE_SIZE))
        for off, word in zip(range(0, 0x40, 8), (0, 8, 0, 0, 0, 8, 0, 0)):
            w(FIFO + off, 8, word)
        w(FIFO + 0x40, 8, limit)
        self.labels[h("g0")] = "g0"
        mem.put_bytes(STATE + 0x720, qc_record(0, "g0"))
        w(STATE + 0xAE0, 8, 1)
        w(STATE + 0xAE8, 8, 0)
        mem.put_bytes(STATE + 0xBC0, SELF)
        w(STATE + 0xBD4, 1, 1)
        for off in (0xB90, 0xB9C):
            for i, word in enumerate(EPOCH):
                w(STATE + off + 4 * i, 4, word)
        w(STATE + 0x78, 8, 0)  # seed tag 0 ("other"), meaning not established
        for i in range(1, 6):
            w(STATE + 0x78 + 8 * i, 8, 0x1000 + i)
        w(STATE + 0xA8, 8, CELL_LOCK)
        w(CELL_LOCK + 0x10, 1, 0)
        w(CELL_LOCK + 0x18, 8, 2)  # shared cell unset
        w(CELL_LOCK + 0x20, 8, 0)
        w(STATE + 0xAD8, 8, METRIC_LOCK)
        w(METRIC_LOCK + 0x10, 1, 0)
        w(STATE + 0xA98, 8, TIMER_PRIMARY)
        w(STATE + 0xA88, 8, 3)
        w(STATE + 0xA90, 4, 900_000_000)
        w(STATE + 0xAB8, 8, TIMER_LEADER)
        w(STATE + 0xAA8, 8, 1)
        w(STATE + 0xAB0, 4, 100_000_000)
        for i, word in enumerate((0, 8, 0, 0)):
            w(STATE + 0x818 + 8 * i, 8, word)
        w(STATE + 0x838, 8, NONE_TAG)
        mem.put_bytes(STATE + 0x7D8, struct.pack("<QQ", 0x73, 0))
        for i, word in enumerate((OUTCAP, OUTBUF, 0)):
            w(STATE + 0x3C0 + 8 * i, 8, word)

    def fifo_view(self):
        mem = self.m.memory
        cap, buf, head, count = (mem.read(FIFO + o, 8) for o in (0, 8, 0x10, 0x18))
        order = [mem.read(buf + 8 * ((head + i) % cap), 8) for i in range(count)]
        if mem.read(FIFO + 0x20, 8) == NICHE:
            root, height, length = (mem.read(FIFO + o, 8) for o in (0x28, 0x30, 0x38))
            rows = []

            def walk(node, depth):
                size = mem.read(node + 0x1C2, 2)
                for i in range(size):
                    if depth:
                        walk(mem.read(node + 0x1C8 + 8 * i, 8), depth - 1)
                    rows.append((mem.read(node + 0x168 + 8 * i, 8), mem.bytes_at(node + 32 * i, 32)))
                if depth:
                    walk(mem.read(node + 0x1C8 + 8 * size, 8), depth - 1)

            if root:
                walk(root, height)
            require(len(rows) == length, "tree length")
            form = f"tree{height}"
        else:
            mcap, mbuf, mhead, length = (mem.read(FIFO + o, 8) for o in (0x20, 0x28, 0x30, 0x38))
            rows = [(mem.read(mbuf + 40 * ((mhead + i) % mcap), 8), mem.bytes_at(mbuf + 40 * ((mhead + i) % mcap) + 8, 32))
                    for i in range(length)]
            form = "ring"
        keys = [k for k, _ in rows]
        require(keys == sorted(set(keys)), "certified rows not strictly ascending")
        return order, form, rows

    # -------------------------------------------------------------- steps
    def step(self, ident, action, arg):
        mem = self.m.memory
        self.events = []
        al = "-"
        if action == "construct":
            self.construct(arg)
            before = after = None
        else:
            before = mem.bytes_at(STATE, STATE_SIZE)
            if action == "qc":
                round_, label = arg
                self.labels[h(label)] = label
                buf = QCBUF + 0x80 * (int(ident[1:]) % 0x1E0)
                mem.put_bytes(buf, qc_record(round_, label))
                al = self.m.run(PROCESS_QC, {x.RDI: STATE, x.RSI: buf}) & 0xFF
            elif action == "tc":
                mem.put_bytes(TCBUF, tc_record(arg))
                al = self.m.run(ADVANCE, {x.RDI: STATE, x.RSI: arg, x.RDX: TCBUF}) & 0xFF
            elif action == "timeout":
                self.m.run(LOCAL_TIMEOUT, {x.RDI: STATE})
            elif action == "clock":
                for i, word in enumerate(arg):
                    mem.write(STATE + 0xB9C + 4 * i, 4, word)
            else:
                raise Mismatch(f"action {action}")
            after = mem.bytes_at(STATE, STATE_SIZE)
            covered = set()
            for off, size in FIELDS.values():
                covered.update(range(off, off + size))
            if action == "clock":
                covered.update(range(0xB9C, 0xBA8))
            stray = [i for i in range(STATE_SIZE) if before[i] != after[i] and i not in covered]
            require(not stray, f"{ident}: untracked state writes at {[hex(i) for i in stray[:4]]}")
        require(mem.read(CELL_LOCK + 0x10, 1) == 0 and mem.read(METRIC_LOCK + 0x10, 1) == 0, f"{ident}: lock held")
        return self.row(ident, action, arg, al, before, after)

    def row(self, ident, action, arg, al, before, after):
        mem = self.m.memory
        rd = lambda off: mem.read(STATE + off, 8)
        order, form, rows = self.fifo_view()
        hq = mem.bytes_at(STATE + 0x720, 0x68)
        replaced = "-"
        if before is not None:
            replaced = "yes" if before[0x720:0x788] != after[0x720:0x788] else "no"
        last_tc = mem.read(STATE + 0x838, 8)
        cell_tag, cell_round = mem.read(CELL_LOCK + 0x18, 8), mem.read(CELL_LOCK + 0x20, 8)
        out_len = rd(0x3D0)
        out_tags = ",".join(str(mem.read(OUTBUF + 0x178 * i, 8) - NICHE) for i in range(out_len)) or "-"
        effects = []
        for ev in self.events:
            effects.append(":".join(str(v) for v in ev))
        if action == "construct":
            inp = f"limit={arg}"
        elif action == "qc":
            inp = f"{arg[0]}:{arg[1]}:{h(arg[1]).hex()}"
        elif action == "clock":
            inp = ":".join(f"{v:#x}" if i == 0 else str(v) for i, v in enumerate(arg))
        else:
            inp = str(arg) if arg is not None else "-"
        return (
            ident, action, inp, str(al), str(rd(0xAE0)), str(rd(0xAE8)),
            f"{struct.unpack_from('<Q', hq, 0x30)[0]}:{self.name(hq[0x48:])}:{struct.unpack_from('<Q', hq, 0x40)[0]}",
            replaced, ",".join(map(str, order)) or "-",
            f"{form}:" + (",".join(f"{k}={self.name(v)}" for k, v in rows) or "-"),
            f"{mem.read(STATE + 0x8D0, 1)}:{mem.read(STATE + 0x8D1, 1)}", str(rd(0x8C8)),
            "none" if last_tc == NONE_TAG else f"round={mem.read(STATE + 0x850, 8)}",
            f"{mem.read(STATE + 0xAA0, 1)}:{mem.read(STATE + 0xAC0, 1)}",
            ":".join(f"{mem.read(STATE + 0xB90 + 4 * i, 4):#x}" if i == 0 else str(mem.read(STATE + 0xB90 + 4 * i, 4))
                     for i in range(3)),
            f"{cell_tag}:{cell_round}", out_tags, ";".join(effects) or "-",
        )


# ---------------------------------------------------------------- traces

def clock(date, secs, nanos):
    return (date, secs, nanos)


def trace_a():
    """Certificates, timeouts, reordering, equivocation and a restart at the constructor limit."""
    return [
        ("A00", "construct", LIMIT),
        ("A01", "qc", (1, "b1")),          # first certificate: miss, replace, advance 1 -> 2
        ("A02", "qc", (2, "b2")),          # 2 -> 3
        ("A03", "qc", (2, "b2")),          # duplicate certificate: equal, stale
        ("A04", "qc", (2, "b2x")),         # conflicting certificate for a certified round
        ("A05", "qc", (1, "b1x")),         # conflicting certificate for an older round
        ("A06", "timeout", None),          # local timeout in round 3
        ("A07", "timeout", None),          # second local timeout in the same round
        ("A08", "clock", clock(DATE_2026_12_16, 100, 0)),
        ("A09", "tc", 3),                  # TC for the current round: 3 -> 4 with a TC
        ("A10", "timeout", None),          # local timeout in round 4 also sends the last TC
        ("A11", "qc", (6, "b6")),          # skipped rounds: 4 -> 7; the last TC becomes None
        ("A12", "qc", (4, "b4")),          # late certificate for an older round
        ("A13", "qc", (5, "b5")),
        ("A14", "qc", (7, "b7")),          # 7 -> 8
        ("A15", "tc", 5),                  # stale TC
        ("A16", "qc", (4, "b4x")),         # conflict with a late-recorded round
        ("A17", "construct", LIMIT),       # restart: a newly constructed state
        ("A18", "qc", (7, "b7")),          # constructor-style in-place certificate
        ("A19", "qc", (2, "b2x")),         # the pre-restart conflict is not remembered
        ("A20", "qc", (7, "b7x")),         # post-restart conflict
        ("A21", "timeout", None),
    ]


def trace_b():
    """FIFO eviction across steps with limit 3 (the node's constructor stores 100,000;
    this limit only shows the code's eviction order on a short trace)."""
    rows = [("B00", "construct", 3)]
    rows += [(f"B{i:02d}", "qc", (i, f"b{i}")) for i in range(1, 6)]
    rows += [
        ("B06", "qc", (1, "b1x")),   # round 1 was evicted: a conflicting certificate is a miss
        ("B07", "qc", (4, "b4x")),   # round 4 is still held: conflict
        ("B08", "qc", (3, "b3x")),   # round 3 was evicted by B06
        ("B09", "qc", (5, "b5")),
    ]
    return rows


def trace_c():
    """66 certificates move the certified map from the ring to the B-tree form, then the
    tree answers duplicate, conflicting and late certificates."""
    rows = [("C00", "construct", LIMIT)]
    rows += [(f"C{i:02d}", "qc", (i, f"c{i}")) for i in range(1, 67)]
    rows += [
        ("C67", "qc", (10, "c10")),
        ("C68", "qc", (10, "c10x")),
        ("C69", "qc", (64, "c64x")),
        ("C70", "qc", (80, "c80")),
        ("C71", "qc", (70, "c70")),
        ("C72", "qc", (70, "c70x")),
    ]
    return rows


TRACES = (trace_a, trace_b, trace_c)
COLUMNS = ("id", "step", "input", "al", "round", "voted", "highest", "replaced", "fifo", "certified",
           "flags", "counter", "last_tc", "timers", "min_vote", "cell", "outbound", "effects")


def run_traces(img, patches=None):
    table = []
    seen = set()
    for make in TRACES:
        t = Trace(img, patches)
        for ident, action, arg in make():
            try:
                table.append(t.step(ident, action, arg))
            except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as exc:
                table.append((ident, action, "-", "halt") + ("-",) * (len(COLUMNS) - 5)
                             + (type(exc).__name__ + ":" + str(exc)[:60].replace(" ", "_"),))
                break
        seen |= t.m.seen
    return table, seen


# ---------------------------------------------------------------- controls

CONTROLS = [
    ("K01", 0x2E087A2, "76", "72", "jbe->jb: an equal-round certificate replaces the highest QC"),
    ("K02", 0x2E1FF63, "84", "85", "je->jne after the 32-byte hash comparison"),
    ("K03", 0x2CACF97, "7662", "7262", "FIFO insertion trim at length == limit"),
    ("K04", 0x2DB9BAC, "49837f183f", "49837f183e", "ring->tree threshold 63 -> 62"),
    ("K05", 0x2E1994B, "72", "76", "jb->jbe: an equal certificate round is stale"),
    ("K06", 0x2E19DF8, "0000", "0100", "advance leaves the timed-out flag set"),
    ("K07", 0x2E15691, "c683d008000001", "c683d008000000", "local timeout stores 0 in the timed-out flag"),
    ("K08", 0x2E156F3, "483983380800", "483983400800", "local timeout tests +0x840 for the last TC"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        table, _ = run_traces(img, patches)
        changed = [a[0] for a, b in zip(base, table) if a != b]
        if len(table) != len(base):
            changed.append(f"rows={len(table)}")
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed[:12])
                     + (",..." if len(changed) > 12 else "")))
    return rows


# ---------------------------------------------------------------- facts

def static_facts(img, seen):
    rows = []
    for start in sorted(REAL):
        s, e = img.exact_fde(start)
        require(s == start, f"FDE at {start:#x}")
        body = bytes(img.blob[img.offset(s):img.offset(e)])
        hit = sum(1 for va in seen if s <= va < e)
        rows.append(("fde", f"{s:#x}", f"{e:#x}", f"{e - s}:{hit}", hashlib.sha256(body).hexdigest()))
    spans = [img.exact_fde(s) for s in REAL]
    outside = sorted(va for va in seen if not any(s <= va < e for s, e in spans))
    require(not outside, f"executed outside the listed FDEs: {[hex(v) for v in outside[:3]]}")
    rel = img.relative()
    for slot, target in sorted(SLOTS.items()):
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    rows.append(("slot", f"{GROW_SLOT:#x}", f"{rel[GROW_SLOT]:#x}", "R_X86_64_RELATIVE", "outbound growth"))
    for slot in (MEMCPY_SLOT, MEMMOVE_SLOT):
        require(slot not in rel, f"{slot:#x} is an import")
    for va, raw in sorted(LOCAL_SITES.items()):
        rows.append(("local_decode", f"{va:#x}", raw, "-", "-"))
    return rows


FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "trace.tsv": COLUMNS,
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_steps", "step_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img, controls=True):
    LOCAL_SITES.clear()
    with local_forms():
        table, seen = run_traces(img)
        for row in table:
            require(row[3] != "halt", f"{row[0]} halted: {row[-1]}")
        tables = {"facts.tsv": static_facts(img, seen), "trace.tsv": table}
        if controls:
            tables["controls.tsv"] = control_table(img, table)
    return {name: render(FILES[name], rows) for name, rows in tables.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="regenerate the retained TSV files")
    ap.add_argument("--no-controls", action="store_true", help="skip the mutation controls")
    args = ap.parse_args()
    texts = derive(x.load_image(), controls=not args.no_controls)
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"trace steps {len(texts['trace.tsv'].splitlines()) - 1}"
          + (f"; controls {len(texts['controls.tsv'].splitlines()) - 1} detected" if "controls.tsv" in texts else ""))
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
