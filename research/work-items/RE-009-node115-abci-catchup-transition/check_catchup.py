#!/usr/bin/env python3
"""Read node #115 as data. Interpret the constructor, poll application and root selector."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/x86_115.py").exists())
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CTOR, APPLY, SELECT = 0x2D275D0, 0x2D23610, 0x2D25620
HIGH, MAX = 1 << 63, (1 << 64) - 1
EPOCH = 0xF6401A
CURRENT = (EPOCH, 25, 10)
PREVIOUS = (EPOCH, 1, 0)
# Hooks are at the opaque worker boundaries, not the joins or the map.
BODIES = {
    CTOR, APPLY, SELECT, 0x2BDF270, 0x231BF90, 0x2825A30, 0x26A1E90, 0x231B370,
    0x24C8560, 0x24BE7C0, 0x24DEBD0, 0x5800D70, 0x5962D20, 0x5963650, 0x236EAA0,
    0x24FEB30, 0x23B8E90, 0x23729F0, 0x4F40550, 0x4F73C60, 0x1D09A40,
    0x26DDC70, 0x1CA1B90, 0x244C950,
}


def need(truth, message):
    if not truth:
        raise x.EvidenceError(message)


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def stamp(date, seconds, nanos):
    return struct.pack("<III", date, seconds, nanos)


def key(i):
    return bytes(((5 - i % 6) * 31 + j) % 256 for j in range(32))


def item(i, j):
    return (i + 1) * 100 + j


@dataclass(frozen=True)
class Case:
    name: str
    height: int = 80
    freeze: str = "-"
    after: str = "keep"
    round: int = 12
    parent: int = 10
    pair_a: int = 3
    pair_b: int = 6
    tag: int = 3
    headers: int = 3
    payloads: int = 3
    stop: int = -1
    result_delta: int = 0
    pending: int = 2
    skew: int = 0
    date: int = EPOCH
    seconds: int = 30
    nanos: int = 1
    period: int = 1000
    mark: int = 30

    def incoming(self):
        return stamp(self.date, self.seconds, self.nanos)


CASES = (
    Case("plain"),
    Case("empty", headers=0, payloads=0, pending=0),
    Case("one", headers=1, payloads=1, pending=1, round=MAX),
    Case("all-bypassed", stop=0),
    Case("early-niche", stop=2, headers=5, payloads=5),
    Case("duplicates", headers=12, payloads=12, pending=5),
    Case("ring-limit", headers=64, payloads=64),
    Case("promote", headers=65, payloads=65),
    Case("tree-grow", headers=79, payloads=79),
    Case("before-epoch", date=0xFFFFE010, mark=0),
    Case("older-advancing-bucket", seconds=20, mark=19),
    Case("same", seconds=25, nanos=10),
    Case("nano-tick", seconds=25, nanos=11),
    Case("wide-div", date=2025 << 13 | 1 << 4 | 12, period=5 << 30, mark=0),
    Case("zero-div", period=0),
    Case("zero-wide-div", period=0, date=2025 << 13 | 1 << 4 | 12),
    Case("ctor-past", freeze="79"),
    Case("fixed-bypasses-first", height=10000, freeze="9999", round=9),
    Case("frozen", freeze="80", round=9, tag=2),
    Case("equal-round", round=10, tag=2),
    Case("older-round", round=9),
    Case("parent", parent=8, pair_a=4),
    Case("low-pair", pair_a=7, payloads=1),
    Case("high-pair", pair_b=0, payloads=2),
    Case("count", payloads=1, tag=2),
    Case("extra", payloads=4),
    Case("wrong-chain", tag=2),
    Case("outcomes-short", result_delta=-1),
    Case("outcomes-long", result_delta=1),
    Case("skew", skew=1, after="80"),
    Case("wrapped", height=MAX),
    Case("past-after", after="80"),
    Case("past-after-fixed", height=9999, after="9998"),
    Case("freeze-today", freeze="81"),
    Case("becomes-frozen", after="81"),
    Case("clear", freeze="82", after="-"),
    Case("change", freeze="82", after="85"),
    Case("same-freeze", freeze="82", after="82"),
    Case("last", height=MAX-1, after=str(MAX)),
)


class Poll(x.Machine):
    """Synthetic single-owner fixture. All pointers refer to interpreter memory."""

    def __init__(self, image, case, patches=None):
        super().__init__(image, patches)
        self.memory.reset()
        self.case = case
        self.real = frozenset(BODIES)
        self.events = []
        self.read = self.memory.read
        self.fill = self.memory.put_bytes
        self.get_bytes = self.memory.bytes_at
        self.next_free = x.HEAP_BASE + 0x1000
        self.allocations = {}
        self.state = self.alloc(0x5000)
        self.counter = self.alloc(24)
        self.context = self.alloc(0x470)
        self.initial = self.alloc(0x438)
        self.out = self.alloc(0x100)
        self.input = self.alloc(0x20)
        self.header = self.alloc(0x48)
        self.header_rows = []
        self.batches = []
        self.pending = []
        self.calls = {
            0x5C842E0: Poll.now, 0x5C84210: Poll.elapsed,
            0x2BDF8F0: Poll.bucket, 0x26D4660: Poll.timer,
            0x27048A0: Poll.pending_loop, 0x22ED710: Poll.execute, 0x22ED900: Poll.end_block,
        }
        self.memory.statics[0x64E0168] = self.alloc(64)
        self.fill(self.memory.statics[0x64E0168], bytes(64))
        for slot, fn in {
            0x64DF480: Poll.allocate, 0x64DF588: Poll.resize, 0x64DF4A0: Poll.drop,
            0x64E80E8: Poll.initialize, 0x64E4F00: Poll.queue, 0x64E1010: Poll.tick,
            0x64DF730: Poll.panic, 0x64E80D8: Poll.differ, 0x64E80E0: Poll.differ,
            0x64DFA18: Poll.differ, 0x64E1E68: Poll.differ,
        }.items():
            target = image.relative()[slot]
            self.memory.statics[slot] = target
            self.slots[target] = fn
        for slot in (0x64E5E60, 0x64EBF50, 0x64E5978):
            self.memory.statics[slot] = image.relative()[slot]
        # These two imported libc functions have GLOB_DAT, not RELATIVE relocations.
        for slot in (0x64DF508, 0x64DF568):
            self.memory.statics[slot] = slot
            self.slots[slot] = Poll.copy

    def alloc(self, n):
        need(0 < n < x.HEAP_SIZE, f"allocation size {n}")
        ptr = self.next_free
        self.next_free += (n + 15) & ~15
        need(self.next_free < x.HEAP_BASE + x.HEAP_SIZE, "fixture heap exhausted")
        self.allocations[ptr] = n
        return ptr

    def triple(self, address):
        return struct.unpack("<QQQ", self.get_bytes(address, 24))

    def args(self):
        return tuple(self.regs[r] for r in (x.RDI, x.RSI, x.RDX))

    def allocate(self):
        self.regs[x.RAX] = self.alloc(self.regs[x.RDI])

    def resize(self):
        ptr, size, _ = self.args()
        old = self.allocations.pop(ptr)
        new = self.alloc(size)
        self.memory.copy(new, ptr, min(size, old))
        self.regs[x.RAX] = new

    def drop(self):
        ptr, size, _ = self.args()
        need(self.allocations.pop(ptr, None) == size, f"bad deallocation {ptr:#x}/{size}")
        self.regs[x.RAX] = x.POISON

    def copy(self):
        dest, source, n = self.args()
        if n:
            self.memory.copy(dest, source, n)
        self.regs[x.RAX] = dest

    def initialize(self):
        dst, arg, _ = self.args()
        need(arg == self.initial, "unexpected constructor input")
        self.memory.copy(dst, arg, 0x420)
        self.fill(dst + 0x420, bytes(0x30))
        self.regs[x.RAX] = dst

    def panic(self):
        _, _, location = self.args()
        if location == 0x642D380:
            raise x.Panicked("past-" + self.phase)
        raise x.Panicked({0x64510D8: "frozen", 0x6451060: "round", 0x64510C0: "chain"}[location])

    def differ(self):
        _, left, right = self.args()
        location = self.regs[x.R9]
        label = {0x6451078: "parent", 0x6451090: "pair", 0x64510A8: "count",
                 0x6437590: "outcomes", 0x6451130: "counter"}[location]
        n = 16 if label == "pair" else 8
        need(self.get_bytes(left, n) != self.get_bytes(right, n), "identical assertion operands")
        raise x.Panicked(label)

    def now(self):
        need(self.regs[x.RDI] == 1, "clock id")
        self.regs[x.RAX] = 123
        self.regs[x.RDX] = 0
        self.keep_rdx = True

    def elapsed(self):
        dst, _, _ = self.args()
        # No elapsed measurement, so the timer observation is zero.
        self.fill(dst, words(1, 0, 0))
        self.regs[x.RAX] = dst

    def timer(self):
        self.regs[x.RAX] = self.alloc(32)

    def tick(self):
        self.regs[x.RAX] = x.POISON

    def bucket(self):
        capture = self.regs[x.RDI]
        state, incoming, previous = self.triple(capture)
        flag = self.read(capture + 24, 8)
        need(state == self.state and self.read(flag, 1) == 1, "bucket capture")
        need(self.get_bytes(incoming, 12) == self.case.incoming(), "bucket incoming clock")
        need(self.get_bytes(previous, 12) == stamp(*CURRENT), "bucket old clock")
        need(self.read(state, 8) == 0, "action tag not cleared")
        self.events.append("B")

    def queue(self):
        dst, queue, cutoff = self.args()
        need(queue == self.state + 0x40C0, "queue pointer")
        need(self.get_bytes(cutoff, 12) == self.get_bytes(self.state + 0x60, 12), "pending cutoff")
        self.events.append("Q")
        n = self.case.pending
        ptr = self.alloc(n * 328) if n else 8
        for i in range(n):
            self.fill(ptr + i * 328, words(i + 40))
        self.fill(dst, words(n, ptr, n))
        self.regs[x.RAX] = dst

    def pending_loop(self):
        rows, dest, _ = self.args()
        ptr, cursor, cap = self.triple(rows)
        length, start, dst = self.triple(dest)
        n = self.case.pending
        need((cursor, cap, self.read(rows + 24, 8)) == (ptr, n, ptr + 328*n), "pending iterator")
        need(start == 0 and self.read(dest + 24, 8) == self.state, "pending closure")
        for i in range(n):
            receipt = self.read(ptr + i * 328, 8) + 1
            self.fill(dst + i * 360, words(receipt))
            self.pending.append(receipt)
            self.events.append("P")
        self.fill(length, words(n))
        self.regs[x.RAX] = x.POISON

    def execute(self):
        dst, state_slot, prepared = self.args()
        need(state_slot == self.context + 0x450, "worker state slot")
        cap, ptr, n = self.triple(prepared)
        need(cap == self.case.headers, "batch capacity")
        self.events.append("X" + str(n))
        for i in range(n):
            arg = ptr + i * 32
            batch = self.read(arg, 8)
            triple = self.triple(arg + 8)
            need((batch, triple) == self.batches[i], f"wrong prepared row {i}")
        count = n + self.case.result_delta
        result = self.alloc(count * 24) if count else 8
        for i in range(count):
            m = (i + 1) % 4
            outcomes = self.alloc(m * 64) if m else 8
            for j in range(m):
                self.fill(outcomes + j * 64, words(item(i, j)))
            self.fill(result + 24*i, words(m, outcomes, m))
        self.fill(dst, words(count, result, count))
        self.regs[x.RAX] = dst

    def set_freeze(self, raw):
        self.fill(self.state + 0x10E8, words(raw != "-", 0 if raw == "-" else int(raw)))

    def end_block(self):
        dst, slot, mode = self.args()
        need(slot == self.context + 0x450 and mode == 1, "end state or replay flag")
        self.events.append("E")
        if self.case.after != "keep":
            self.set_freeze(self.case.after)
        height = self.read(self.state + 0x28, 8)
        self.fill(self.state + 0x28, words(height + self.case.skew))
        self.end = bytes([0x5C])*24
        for n in (1, 2):
            ptr = self.alloc(104*n)
            self.fill(ptr, bytes([n]) * (104*n))
            self.end += words(n, ptr, n)
        self.fill(dst, self.end)
        self.regs[x.RAX] = dst

    def initialize_inputs(self):
        c = self.case
        self.fill(self.state, words(1, 99))
        self.fill(self.state + 0x18, words(3, 6, c.height, 10))
        self.fill(self.state + 0x60, stamp(*CURRENT) + stamp(*PREVIOUS))
        self.fill(self.state + 0xB9A, bytes([c.tag]))
        self.set_freeze(c.freeze)
        self.fill(self.state + 0x39A8, words(0, 0))
        self.fill(self.state + 0x39C8, words(0))
        self.fill(self.state + 0x4198, words(c.period, c.mark))
        self.fill(self.counter, words(1, 1, c.height))
        self.fill(self.initial, words(2))
        self.fill(self.initial + 0x420, words(self.state, self.counter, 0))
        checks = self.alloc(c.payloads * 24) if c.payloads else 8
        rows = self.alloc(c.headers * 40) if c.headers else 8
        self.fill(self.input, words(c.payloads, checks, c.payloads, self.header))
        self.fill(self.header, words(c.headers, rows, c.headers, c.round, c.parent, c.pair_a,
                                    c.pair_b) + c.incoming())
        for i in range(c.headers):
            arc = self.alloc(32)
            self.fill(arc, words(1, 1, i))
            self.fill(rows + 40*i, key(i) + words(arc))
            self.header_rows.append(arc)
        for i in range(c.payloads):
            n = (i + 2) % 4
            ptr = self.alloc(n * 112) if n else 8
            for j in range(n):
                self.fill(ptr + j * 112, words(0x1A2))
            row = (HIGH if i == c.stop else n, ptr, n)
            self.fill(checks + 24*i, words(*row))
            if i < c.headers:
                self.batches.append((self.header_rows[i] + 16, row))

    def observe(self):
        need(all(self.triple(arc) == (1, 1, i) for i, arc in enumerate(self.header_rows)), "changed Arc")
        need(self.get_bytes(self.out + 0x30, 72) == self.end, "changed end vectors")
        need(self.read(self.out + 0x78, 8) == HIGH, "root must be None")
        need(self.get_bytes(self.out + 0xF9, 7) == bytes([x.STACK_MARK])*7, "output overrun")
        _, ptr, n = self.triple(self.out)
        got = [self.read(ptr + i * 360, 8) for i in range(n)]
        need(got == self.pending, "pending vector")
        _, rows, count = self.triple(self.out + 24)
        for i in range(count):
            group = rows + i * 56
            need(self.get_bytes(group, 32) == key(i), "receipt key")
            cap, ptr, n = self.triple(group + 32)
            need(cap == n == (i + 1) % 4, "receipt descriptor")
            for j in range(n):
                need(self.read(ptr + j * 64, 8) == item(i, j), "receipt item")
        return f"ok/{count}/{self.read(self.out + 0xF8, 1)}"

    def step(self, row):
        if row.va == SELECT:
            self.phase = "ctor" if self.phase == "init" else "select"
        return super().step(row)

    def sample(self):
        self.initialize_inputs()
        self.phase = "init"
        try:
            result = self.run(CTOR, {x.RDI: self.context, x.RSI: self.initial})
            need(result == self.context, "constructor return pointer")
            need(self.triple(result + 0x450) == (self.state, self.counter, EPOCH), "constructor state")
            need(self.read(result + 0x468, 6) == 0, "constructor flags")
            self.phase = "apply"
            result = self.run(APPLY, {x.RDI: self.out, x.RSI: self.context, x.RDX: self.input})
            need(result == self.out, "application return pointer")
            code = self.observe()
        except x.Panicked as stop:
            code = str(stop)
        except x.Halt as stop:
            if str(stop) not in ("division by zero at 0x2bdf405", "division by zero at 0x2bdf53a"):
                raise
            code = "zero"
        read = self.read
        state = self.state
        clocks = struct.unpack("<IIIIII", self.get_bytes(state + 0x60, 24))
        freeze = read(state + 0x10F0, 8) if read(state + 0x10E8, 8) else "-"
        fields = (code, "".join(self.events) or "-", read(state + 0x28, 8), read(state + 0x30, 8),
                  read(self.counter + 16, 8), freeze, read(state, 8), read(state+8, 8),
                  read(state + 0x41A0, 8), *clocks)
        return "|".join(map(str, fields))
