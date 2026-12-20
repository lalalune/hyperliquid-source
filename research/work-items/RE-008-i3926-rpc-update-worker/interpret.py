"""Interpret the #115 consensus RPC worker, its UTC gate and receiver cleanup."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

POLL, TAKE, RELEASE = 0x4FAF9C0, 0x5AABB20, 0x4F354E0
GATE, CONVERT, ROLLOVER, DAYS = 0x154CE40, 0x15ED960, 0x162A9A0, 0x16290D0
TIME, INIT, LOCK, UNLOCK = 0x1629690, 0x5C87D50, 0x5BB59D0, 0x5BB5650
LENGTHS = {POLL: 1537, RELEASE: 137, GATE: 416, CONVERT: 545, ROLLOVER: 354, DAYS: 556}
BINDINGS = {0x64E0990: TIME, 0x64E0008: GATE, 0x64E0F70: CONVERT, 0x64E0F78: ROLLOVER,
            0x64E0AA0: DAYS, 0x64DF9F0: INIT, 0x64E01F8: LOCK, 0x64E0F38: UNLOCK,
            0x64E1360: 0x1681E80, 0x64E1368: 0x1681E60,
            0x64E7258: 0x5A8E800, 0x64E7260: 0x5A8E320, 0x64E7208: 0x5A8C110,
            0x64E72E8: 0x5A8D490, 0x64E4CA8: 0x5A8C0F0}
FRAME, CHANNEL, COUNT, TX, BLOCK, OWNER, CTX = [x.HEAP_BASE + n * 0x400 for n in range(1, 8)]
OBJECTS = (CHANNEL, COUNT, TX, BLOCK, OWNER)
KEY_PATH = 0x432E8E
ONCE = 0x64F01D8
S = 1_000_000_000


def demand(ok, why):
    if not ok:
        raise ValueError(why)


def day(ns):
    # 1970 starts on a Thursday. Chrono stores common-year flag 8 and
    # predecessor Wednesday 2 (vendor/chrono-0.4.38/src/naive/internals.rs).
    seconds, nanos = divmod(ns, S)
    offset, seconds = divmod(seconds, 86400)
    demand(0 <= offset < 365, "test date")
    return struct.pack("<III", 1970 << 13 | (offset + 1) << 4 | 10, seconds, nanos)


def key(n):
    return bytes((i * 7) & 255 for i in range(24)) + n.to_bytes(8, "big")


class Stopped(Exception):
    pass


class Worker:
    machine = x.Machine

    def __init__(self, image, patches=None):
        self.m = self.machine(image, patches)
        self.mem = self.m.memory
        self.m.real = frozenset(set(LENGTHS) - {POLL})
        self.mem.statics.update(BINDINGS)
        self.m.calls.update({
            TAKE: self.receive, 0x5AAB0D0: self.drop_rx, 0x4E3F320: self.report,
            0x4F295C0: lambda m: self.length(m, 1), 0x4F29F00: lambda m: self.length(m, 0),
            0x4F25D60: lambda m: self.insert(m, 1), 0x4F0F310: lambda m: self.insert(m, 0),
        })
        self.m.slots.update({TIME: self.now, INIT: self.init, LOCK: self.lock, UNLOCK: self.unlock})
        for addr in [0x1681E80, 0x1681E60]:
            self.m.slots[addr] = lambda m, v=addr: self.panic(m, v)
        for addr, field in [(0x5A8E800, 32), (0x5A8E320, 40), (0x5A8C110, 48),
                            (0x5A8D490, 0), (0x5A8C0F0, 8)]:
            self.m.slots[addr] = lambda m, f=field: self.slow(m, f)

    def reset(self, cold=False, contended=False, refs=2):
        self.serial = 0
        self.mem.reset(0x3000)
        self.mem.statics[ONCE] = 3 if cold else 0
        self.mem.put_bytes(FRAME, struct.pack("<7QdI", CHANNEL, COUNT, 0x91998A, 10, TX,
                                               BLOCK, OWNER, 60., 0))
        self.mem.write(FRAME+128, 1, 0)
        self.mem.write(OWNER+16, 1, 1 if contended else 0)
        for ptr, value in zip(OBJECTS, refs if isinstance(refs, tuple) else (refs,) * 5, strict=True):
            self.mem.write(ptr, 8, value)
        self.mem.write(COUNT+16, 8, 0)
        self.stores = [{}, {}]
        self.events, self.queue = [], []
        self.current = None
        self.m.seen.clear()

    def receive(self, m):
        dst, ref, cx = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        demand(cx == CTX and ref == FRAME+104 and self.mem.read(ref, 8) == FRAME, "receive state")
        demand(self.queue and self.current is None, "receive order")
        tag, ident, ns = self.queue.pop(0)
        self.mem.write(dst, 1, tag)
        if tag < 2:
            self.serial += 1
            token = x.HEAP_BASE + 0x2000 + self.serial * 8
            self.mem.put_bytes(dst+1, key(ident))
            self.mem.write(dst+40, 8, token)
            self.current = (tag, ident, token, ns)
        self.events.append(("rx", tag))
        m.regs[x.RAX] = dst

    def now(self, m):
        demand(self.current is not None, "clock without an update")
        tag, ident, ptr, ns = self.current
        remain = self.mem.read(COUNT+16, 8)
        demand(remain == sum(q[0] < 2 for q in self.queue), "pending count")
        self.mem.put_bytes(m.regs[x.RDI], day(ns))
        m.regs[x.RAX] = m.regs[x.RDI]
        self.events.append(("time", ns, remain))

    def init(self, m):
        state, flag, arg, vt, loc = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
        demand((state, flag, vt, loc) == (ONCE, 1, 0x63FE250, 0x63FE278), "lazy arguments")
        demand(self.mem.read(self.mem.read(arg, 8), 8) == 0x64F01C0, "lazy payload")
        self.mem.statics[ONCE] = 0
        self.events.append(("init",))

    def lock(self, m):
        demand(m.regs[x.RDI] == OWNER+16 and m.regs[x.RDX] == S, "lock")
        self.mem.write(OWNER+16, 1, 3)
        self.events.append(("lock",))

    def unlock(self, m):
        demand(m.regs[x.RDI] == OWNER+16 and m.regs[x.RSI] == 0, "unlock")
        self.mem.write(OWNER+16, 1, 0)
        self.events.append(("unlock",))

    def length(self, m, which):
        reg = TX if which else BLOCK
        demand([m.regs[r] for r in (x.RDI, x.RSI, x.RCX, x.R8)] ==
               [reg+104, reg+16, 0, 0x649FAA0 if which else 0x649FAB8], "read capture")
        m.regs[x.RAX] = len(self.stores[which])
        self.events.append(("size", which, m.regs[x.RAX]))

    def report(self, m):
        demand(m.regs[x.RSI] == OWNER+24 and self.mem.read(OWNER+16, 1) in (1, 3), "locked owner")
        values = struct.unpack("<8Q", self.mem.bytes_at(m.regs[x.RDX], 64))
        title, nt, a, na, tx, b, nb, blocks = values
        demand((title, nt, a, na, b, nb) == (0x9199CE, 20, 0x9199A7, 13, 0x9199B4, 26), "labels")
        demand((tx, blocks) == (len(self.stores[1]), len(self.stores[0])), "reported counts")
        self.events.append(("report", tx, blocks))
        self.mem.put_bytes(m.regs[x.RDI], day(self.current[3]))
        m.regs[x.RAX] = m.regs[x.RDI]

    def insert(self, m, which):
        tag, ident, token, _ = self.current
        reg = TX if which else BLOCK
        demand(tag == which, "route")
        demand([m.regs[r] for r in (x.RDI, x.RDX, x.RCX)] ==
               [reg+104, 0, 0x649F9F0 if which else 0x649F9D8], "lock capture")
        ptr, k, v, loc = struct.unpack("<4Q", self.mem.bytes_at(m.regs[x.RSI], 32))
        demand(ptr == reg+16 and self.mem.bytes_at(k, 32) == key(ident) and v == token, "key/value")
        demand(struct.unpack("<QQI", self.mem.bytes_at(loc, 20)) ==
               (KEY_PATH, 25, 175 if which else 172), "update site")
        self.stores[which][key(ident)] = self.serial
        self.events.append(("put", which, ident))
        self.current = None

    def drop_rx(self, m):
        demand(m.regs[x.RDI] == FRAME, "receiver drop")
        self.events.append(("closed",))

    def slow(self, m, field):
        p = FRAME+field
        demand(m.regs[x.RDI] == p and self.mem.read(self.mem.read(p, 8), 8) == 0, "last release")
        self.events.append(("drop", field))

    def panic(self, m, fn):
        raise Stopped(fn, m.regs[x.RDI])

    def poll(self, inputs):
        self.events = []
        self.queue = list(inputs)
        self.mem.write(COUNT+16, 8, sum(r[0] < 2 for r in inputs))
        status = self.m.run(POLL, {x.RDI: FRAME, x.RSI: CTX}) & 255
        states = tuple(self.mem.read(FRAME+i, 1) for i in (112, 120, 128))
        demand(not self.queue and self.current is None, "unconsumed input")
        return status, states, self.events
