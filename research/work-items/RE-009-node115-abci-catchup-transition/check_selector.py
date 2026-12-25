"""Static fixtures for non-replay and replay entries of node #115 0x2d25620."""
from dataclasses import dataclass
import struct

from check_catchup import (BODIES, CURRENT, EPOCH, HIGH, MAX, SELECT, Poll,
                           need, stamp, words, x)

# Map operations in each instantiation. Keep the ordinary-mode test detached
# from the poll fixture, which only supplies mode 2.
SELECTOR_BODIES = BODIES | {
    0x1567AD0, 0x1629FB0, 0x16290D0, 0x24C7660, 0x24BC480, 0x24BCD50,
    0x24DEE50, 0x57FDEC0, 0x57FEFC0, 0x5962770, 0x2666C80, 0x2666CD0,
    0x239A3D0, 0x2DD1B80, 0x2DD0B50, 0x24C4720, 0x23A9160, 0x23B34D0,
    0x2347BA0, 0x4F3AA80, 0x4F42BF0, 0x4F81F40, 0x4F735B0, 0x1CD5B10,
    0x26D9CB0, 0x26DE2A0, 0x1C80650, 0x1CD0EE0, 0x1CD02A0, 0x1CBE250,
    0x1CCF470, 0x2444FA0, 0x24738F0, 0x235C070, 0x237BED0, 0x231E050,
}

# Distinct opaque inputs, no node hashing or persistence.
RAW, LINK = bytes([0xCD])*32, bytes([0xFE])*32
SERIALIZED = b"fixture"
SAVED_DATE = EPOCH + 16
VISOR = (EPOCH + 32, 4 * 3600, 222)


@dataclass(frozen=True)
class SelectorCase:
    name: str
    height: int = 101
    freeze: str = "-"
    cadence: int = 10
    mode: int = 0
    size: int = 0
    tree: int = 0
    cleanup: int = 7199
    maintenance: int = 10799
    next_date: int = 0
    daily: int = 0
    spawn_error: int = 0


CASES = (
    SelectorCase("off-interval"),
    SelectorCase("advance-hours", maintenance=10800),
    SelectorCase("advance-date", next_date=1, daily=1),
    SelectorCase("raw", height=100),
    SelectorCase("wide-div", height=1 << 36, cadence=1 << 34),
    SelectorCase("wide-skip", height=1 << 36, cadence=(1 << 34) + 1),
    SelectorCase("zero", cadence=0),
    SelectorCase("zero-wide", height=1 << 36, cadence=0),
    SelectorCase("frozen", freeze="101", cadence=0),
    SelectorCase("planned", freeze="102", height=100),
    SelectorCase("future-fixed", freeze="10001", height=10000, cadence=0),
    SelectorCase("fixed", height=10000, cadence=0),
    SelectorCase("freeze-wins", height=10000, freeze="10000"),
    SelectorCase("past", freeze="100"),
    SelectorCase("past-fixed", height=10000, freeze="9999"),
    SelectorCase("mode-two", mode=2, cadence=0, maintenance=10800),
    SelectorCase("past-fixed-two", mode=2, height=10000, freeze="9999"),
    SelectorCase("past-two", mode=2, freeze="99"),
    SelectorCase("other-mode", mode=1, height=10000, maintenance=10800),
    SelectorCase("cleanup", height=10000, cleanup=7200),
    SelectorCase("cleanup-and-spawn", height=10000, cleanup=86399, maintenance=10800, daily=1),
    SelectorCase("max", height=MAX, freeze=str(MAX), cleanup=7200),
    SelectorCase("overwrite-wrapped", height=4, freeze="4", size=20),
    SelectorCase("prepend", height=1, freeze="1", size=20),
    SelectorCase("middle", height=15, freeze="15", size=20),
    SelectorCase("exactly-fifty", height=10000, size=49),
    SelectorCase("prune", height=10000, size=50),
    SelectorCase("prune-below", height=1, freeze="1", size=50),
    SelectorCase("prune-overwrite", height=44, freeze="44", size=60),
    SelectorCase("promote-both", height=10000, size=64),
    SelectorCase("tree-replace", height=44, freeze="44", size=48, tree=1),
    SelectorCase("tree-add", height=45, freeze="45", size=48, tree=1),
    SelectorCase("tree-prune", height=10000, size=65, tree=1),
    SelectorCase("tree-demote", height=10000, size=28, tree=1),
    SelectorCase("tree-boundary", height=10000, size=32, tree=1),
    SelectorCase("zero-height", height=0, cadence=0, cleanup=89999),
    SelectorCase("invalid-hour", maintenance=90000),
    SelectorCase("overflow", maintenance=921600),
    SelectorCase("date-bypass", maintenance=921600, next_date=1),
    SelectorCase("invalid-cleanup", height=10000, cleanup=90000),
    SelectorCase("mode-two-frozen", mode=2, freeze="101"),
    SelectorCase("spawn-failure", maintenance=10800, spawn_error=1),
)


class Selector(Poll):
    def __init__(self, image, case, patches=None):
        super().__init__(image, case, patches)
        self.real = frozenset(SELECTOR_BODIES)
        self.phase = "select"
        self.db = self.alloc(32)
        self.fill(self.db, words(1, 1))
        self.payload = None
        self.spawned = "-"
        self.token = None
        self.calls.update({
            0x2BB37C0: Selector.raw, 0x22ED1F0: Selector.save,
            0x452AAB0: Selector.link, 0x2C7D760: Selector.visor,
            0x2D46820: Selector.spawn, 0x150D950: Selector.display_error,
        })
        for slot in (0x64E0F58, 0x64E0AB8, 0x64E0AA0, 0x64E5498, 0x64E57C0,
                     0x64E5D60, 0x64E5DA0, 0x64EBE10, 0x64EBE98):
            self.memory.statics[slot] = image.relative()[slot]
        for slot, fn in {
            0x64E0990: Selector.wall_time, 0x64DF6E8: Selector.render,
            0x64E1220: Selector.cleanup, 0x64DF6A0: Selector.thread_error,
        }.items():
            target = image.relative()[slot]
            self.memory.statics[slot] = target
            self.slots[target] = fn
        self.memory.statics[0x64DFE50] = 0x64DFE50
        self.slots[0x64DFE50] = Selector.detach
        config = self.alloc(0x60)
        self.fill(config, bytes(0x60))
        self.memory.statics[0x64E0918] = config

    def raw(self):
        dst, state, log = self.args()
        need((state, log, self.regs[x.RCX]) ==
             (self.state, self.context + 0x330, self.context + 0x20), "raw inputs")
        self.events.append("R")
        self.fill(dst, RAW)
        self.regs[x.RAX] = dst

    def save(self):
        dst, state, name = self.args()
        need(state == self.context + 0x450, "state slot for save")
        token = self.get_bytes(name, self.regs[x.RCX])
        need(token in (b"periodic", b"freeze"), "save directory")
        self.token = token.decode()
        self.events.append(self.token[0].upper())
        serialized = self.alloc(len(SERIALIZED))
        self.fill(serialized, SERIALIZED)
        filename = self.alloc(3)
        self.fill(filename, b"abc")
        self.payload = words(len(SERIALIZED), serialized, len(SERIALIZED), 3, filename, 3, 777)
        self.fill(dst, self.payload)
        self.regs[x.RAX] = dst

    def link(self):
        dst, source, mode = self.args()
        serialized, count, raw = self.triple(source)
        height = self.read(source+24, 8)
        need(self.get_bytes(serialized, count) == SERIALIZED and mode == 1, "link inputs")
        need(self.get_bytes(raw, 32) == RAW and self.read(height, 8) == self.case.height, "link tuple")
        self.fill(dst, LINK)
        self.regs[x.RAX] = dst

    def wall_time(self):
        dst = self.regs[x.RDI]
        c = self.case
        label, value = {
            0x2D26399: ("H", (EPOCH, c.cleanup, 111)),
            0x2D2640D: ("D", (SAVED_DATE, 0, 99)),
            0x2D264FB: ("V", VISOR),
            0x2D2714E: ("M", (EPOCH + c.next_date*16, c.maintenance, 333)),
        }[self.site]
        self.events.append(label)
        if label == "M":
            need(self.read(self.db, 8) == 2, "database not cloned before UTC")
        self.fill(dst, stamp(*value))
        self.regs[x.RAX] = dst

    def render(self):
        dst, _, args = self.args()
        if self.site == 0x2D2647C:
            day = self.read(args + 16, 8)
            need(self.read(day, 4) == EPOCH, "directory day")
        self.fill(dst, words(0, 1, 0))
        self.regs[x.RAX] = dst

    def cleanup(self):
        chain, path, _ = self.args()
        need(chain == 3 and self.triple(path) == (0, 1, 0), "cleanup handoff")
        self.events.append("C")

    def visor(self):
        name, body, location = self.args()
        need((name, location) == (0x64510F0, 0x6451100), "visor metadata")
        expected = self.get_bytes(self.state + 0x10E8, 16)
        expected += words(3, 77, self.case.height) + stamp(*CURRENT) + stamp(*VISOR)
        need(self.get_bytes(body, 64) == expected, "visor fields")

    def spawn(self):
        dst, builder, flag = self.args()
        stack = self.regs[x.RSP]
        db, daily = struct.unpack("<QQ", self.get_bytes(stack+8, 16))
        need(db == self.db and daily == self.case.daily and flag == 0, "closure")
        need(self.read(builder, 8) == HIGH and self.read(builder + 24, 1) == 0, "builder")
        if self.case.spawn_error:
            self.fill(dst, words(0, 42, 0))
        else:
            self.handles = (self.alloc(16), self.alloc(16))
            for ptr in self.handles:
                self.fill(ptr, words(2, 1))
            self.fill(dst, words(*self.handles, 19))
            self.spawned = str(daily)
        self.regs[x.RAX] = dst

    def display_error(self):
        self.regs[x.RAX] = self.alloc(16)

    def thread_error(self):
        if self.regs[x.R8] in (0x63FE660, 0x63FE678):
            raise x.Panicked("overflow" if self.regs[x.R8] == 0x63FE660 else "invalid-hour")
        need(self.regs[x.R8] == 0x6451118, "spawn error location")
        raise x.Panicked("spawn-error")

    def detach(self):
        need(self.regs[x.RDI] == 19, "thread id")
        self.regs[x.RAX] = 0

    def step(self, row):
        self.site = row.va
        return super().step(row)

    def seed_history(self, offset, promotion):
        addr = self.context + offset
        count = self.case.size
        cap = count + 3 if count else 0
        start = cap-2 if count else 0
        ptr = self.alloc(cap * 40) if cap else 8
        self.fill(addr, words(cap, ptr, start, count))
        for i in range(count):
            k = (i+1) * 2
            self.fill(ptr+40*((start+i) % cap), words(k) + bytes([k])*32)
        if self.case.tree:
            dest = self.alloc(24)
            self.run(promotion, {x.RDI: dest, x.RSI: addr})
            self.fill(addr, words(HIGH) + self.get_bytes(dest, 24))

    def history(self, offset, marker):
        addr = self.context + offset
        cap, ptr, head, length = struct.unpack("<QQQQ", self.get_bytes(addr, 32))
        need(length <= 130, "implausible history length")
        def descend(node, depth):
            need(depth <= 4 and node, "node depth")
            n = self.read(node + 0x1C2, 2)
            need(n <= 11, "node length")
            for i in range(n + 1):
                if depth:
                    yield from descend(self.read(node + 0x1C8 + i*8, 8), depth-1)
                if i < n:
                    yield self.read(node + 0x168 + i*8, 8), self.get_bytes(node + i*32, 32)
        if cap == HIGH:
            pairs = list(descend(ptr, head)) if ptr else []
        else:
            rows = [ptr + 40*((head + i) % cap) for i in range(length)]
            pairs = [(self.read(p, 8), self.get_bytes(p+8, 32)) for p in rows]
        need(len(pairs) == length and [k for k, _ in pairs] == sorted(set(k for k, _ in pairs)),
             "history order")
        tokens = []
        for k, value in pairs:
            if value == marker:
                tokens.append(str(k) + "*")
            else:
                need(k < 256 and value == bytes([k])*32, "history value")
                tokens.append(str(k))
        return ",".join(tokens) or "-"

    def sample(self):
        c = self.case
        self.fill(self.context, words(c.mode))
        self.fill(self.context + 0x450, words(self.state, self.counter))
        self.fill(self.context + 0x460, stamp(EPOCH, 30, 9) + bytes([0, c.daily]))
        self.fill(self.state+0x10, words(77, 3, 6, c.height))
        self.fill(self.state+0x60, stamp(*CURRENT))
        self.fill(self.state+0xB9A, bytes([3]))
        self.fill(self.state+0x2C20, words(self.db))
        self.fill(self.state+0x39C8, words(c.cadence))
        self.set_freeze(c.freeze)
        self.seed_history(0x400, 0x23B34D0)
        self.seed_history(0x3E0, 0x23A9160)
        self.seen.clear()
        self.steps = 0
        try:
            self.run(SELECT, {x.RDI: self.out, x.RSI: self.context})
            if self.payload:
                expected = self.payload + words(c.height) + LINK + RAW
                need(self.get_bytes(self.out, 128) == expected, "payload handoff")
            else:
                need(self.read(self.out, 8) == HIGH, "absent payload")
            if self.spawned != "-":
                need([self.read(h, 8) for h in self.handles] == [1, 1], "handle release")
            count = 1 + int(self.spawned != "-")
            need(self.read(self.db, 8) == count, "database release")
            code = "ok"
        except x.Panicked as stop:
            code = str(stop)
        except x.Halt as stop:
            if str(stop) not in ("division by zero at 0x2d257d4", "division by zero at 0x2d257ea"):
                raise
            code = "zero"
        maintenance = struct.unpack("<III", self.get_bytes(self.context + 0x460, 12))
        fields = (code, "".join(self.events) or "-", self.spawned, *maintenance,
                  self.history(0x400, RAW), self.history(0x3E0, LINK))
        return "|".join(map(str, fields))
