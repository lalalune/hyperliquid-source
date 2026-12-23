"""Interpret the single #115 constructor. External operations return fixture values."""
import struct

from byte_progress import require
from x86_115 import HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8

START, END = 0x1546700, 0x1546A6A
CONFIG, STATE = 0x64F06C0, 0x64F0710
MEMCPY, EXCEPTION = 0x70000001, 0x70000002
OUT, NAME, PATH, ACTIVE, FILE, COPY = (HEAP_BASE + 256*i for i in range(1, 7))
WRITER = bytes(range(80))
# Distinguishable calendar words on opposite sides of midnight.
DAY = (2024 << 13) | (60 << 4) | 6
TIMES = (struct.pack("<III", DAY, 86399, 1234), struct.pack("<III", DAY+16, 0, 4567))


class Fault(Exception):
    pass


class Stop(Exception):
    pass


class Open(Machine):
    def __init__(self, image, sites):
        super().__init__(image)
        self.sites = sites
        self.calls = {0x154F5B0: Open.unregister, 0x154F2A0: Open.close,
                      0x63F0A50: Open.resume}
        self.slots = {
            0x1629690: Open.clock, 0x5C87D50: Open.once, 0x141E3A0: Open.format,
            0x1560AB0: Open.register, 0x14C3B30: Open.writer, 0x6355830: Open.allocate,
            0x635DE30: Open.free, MEMCPY: Open.copy, 0x1680E80: Open.invalid,
            0x1680CAB: Open.abort,
        }
        rel = image.relative()
        self.memory.statics = {slot: rel[slot] for slot in (
            0x64E0990, 0x64E0918, 0x64DF9F0, 0x64DF6E8, 0x64E0FB0, 0x64DF4A0,
            0x64E0B68, 0x64E0020, 0x64DF480, 0x64DF6B8, 0x64DF4C0)}
        self.memory.statics[0x64DF508] = MEMCPY

    def event(self, name):
        self.events.append(name)
        if self.fault == name or (self.fault == "double" and name in ("second", "close")):
            raise Fault

    def clock(self):
        self.event("first" if not self.events else "second")
        self.memory.put_bytes(self.regs[RDI], TIMES[self.events[-1] == "second"])

    def invalid(self):
        require((self.regs[RDI], self.regs[RDX]) == (0x43B857, 0x63FDC08), "panic")
        arg, fmt = struct.unpack("<QQ", self.memory.bytes_at(self.regs[RSI], 16))
        require(self.memory.bytes_at(arg, 16) == self.input and fmt == 0x15EBBA0, "panic input")
        self.events.append("invalid")
        raise Stop

    def once(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RCX], self.regs[R8]) ==
                (STATE, 1, 0x63FDBB0, 0x63FDAD0), "Once arguments")
        require(self.memory.read(self.memory.read(self.regs[RDX], 8), 8) == CONFIG, "Once cell")
        self.event("once")
        self.memory.statics[STATE] = 0

    def format(self):
        x, a, y, b = struct.unpack("<4Q", self.memory.bytes_at(self.regs[RDX], 32))
        if self.regs[RSI] == 0x448B77:
            require((x, a, b) == (CONFIG+24, 0x15433A0, 0x15EBBA0)
                    and self.memory.bytes_at(y, 16) == self.input, "configured directory")
            self.event("path")
            addr, value = PATH, self.path
        else:
            require((self.regs[RSI], a, b) == (0x43AA84, 0x15EBBA0, 0x150CE90)
                    and self.memory.bytes_at(x, 16) == struct.pack("<QQ", ACTIVE, len(self.active))
                    and self.memory.read(y, 4) == DAY, "registered directory and initial date")
            self.event("date")
            addr, value = FILE, self.active + b"/20240229"
        self.memory.put_bytes(addr, value)
        self.memory.put_bytes(self.regs[RDI], struct.pack("<3Q", len(value), addr, len(value)))

    def register(self):
        require((self.regs[RSI], self.regs[RDX], self.regs[RCX], self.regs[R8]) ==
                (0x466D9C, 11, PATH, len(self.path)), "registration")
        self.event("register")
        self.memory.put_bytes(ACTIVE, self.active)
        self.memory.put_bytes(self.regs[RDI], self.token)

    def writer(self):
        require(self.memory.read(self.regs[RSI]+8, 8) == FILE, "writer path")
        self.event("writer")
        self.memory.put_bytes(self.regs[RDI], WRITER)

    def allocate(self):
        require(self.regs[RDI] == len(self.active), "allocation length")
        self.event("allocate")
        self.regs[RAX] = COPY

    def copy(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX]) ==
                (COPY, ACTIVE, len(self.active)), "independent directory")
        self.memory.copy(COPY, ACTIVE, len(self.active))
        self.regs[RAX] = COPY
        self.event("copy")

    def free(self):
        p, n, flags = self.regs[RDI], self.regs[RSI], self.regs[RDX]
        require(flags == 0 and (p, n) in ((PATH, len(self.path)), (COPY, len(self.active))),
                "deallocation")
        self.event("free-path" if p == PATH else "free-copy")

    def close(self):
        require(self.memory.bytes_at(self.regs[RDI], 80) == WRITER, "writer drop")
        self.event("close")

    def unregister(self):
        require(self.memory.bytes_at(self.regs[RDI], 48) == self.token, "registration drop")
        self.event("unregister")

    def resume(self):
        require(self.regs[RDI] == EXCEPTION, "exception identity")
        self.events.append("resume")
        raise Stop

    def abort(self):
        self.events.append("abort")
        raise Stop

    def step(self, row):
        sp = self.regs[RSP]
        try:
            return super().step(row)
        except Fault:
            site, = [s for s in self.sites if s["start"] < row.next <= s["end"]]
            require(site["landing"] is not None, "cleanup landing")
            self.regs[RSP], self.regs[RAX] = sp, EXCEPTION
            return site["landing"]

    def case(self, state, name, renamed=False, fault=None):
        self.fault, self.events = fault, []
        m = self.memory
        m.reset(2048)
        m.statics[STATE] = state
        m.put_bytes(NAME, name)
        before = m.bytes_at(OUT, 176)
        self.path = b"/test/hl/data/" + name
        self.input = struct.pack("<QQ", NAME, len(name))
        self.active = self.path + (b"_17" if renamed else b"")
        n = len(self.active)
        self.token = struct.pack("<5Q?7x", n, ACTIVE, n, 0x466D9C, 11, renamed)
        expected = ["first"] + (["once"] if state else [])
        expected += ["path", "register", "free-path", "date", "writer", "allocate", "copy", "second"]
        steps = self.steps
        try:
            result = self.run(START, {RDI: OUT, RSI: NAME, RDX: len(name)})
        except Stop:
            result = None
        if name.startswith(b"/") or name.endswith(b"/"):
            expected = ["first", "invalid"]
        elif fault:
            point = "second" if fault == "double" else fault
            expected = expected[:expected.index(point)+1]
            expected += {"register": ["free-path"], "date": ["unregister"],
                         "writer": ["unregister"], "second": ["free-copy", "close", "unregister"],
                         "double": ["free-copy", "close"]}[fault]
            expected += ["abort" if fault == "double" else "resume"]
        else:
            prefix = struct.pack("<3Q", n, COPY, n) + self.token + WRITER
            require(result == OUT and m.bytes_at(COPY, n) == self.active, "return value")
            require(m.bytes_at(OUT, 168) == prefix + TIMES[0][:4] + TIMES[1], "field transfer")
            require(m.read(OUT+168, 1) == m.read(OUT+170, 1) == 0, "hour and extra flush")
        if expected[-1] != "second":
            require(result is None and m.bytes_at(OUT, 176) == before, "no partial result")
        require(self.events == expected, f"events {self.events}")
        return dict(state=state, name=name.decode(), renamed=renamed, fault=fault, events=self.events,
                    instructions=self.steps-steps)


def exercise(im, sites):
    vm = Open(im, sites)
    cases = []
    for state in (0, 3):
        for name in (b"", b"a", b"a/b", "é".encode(), b"/", b"/a", b"a/"):
            cases.append(vm.case(state, name))
        cases.append(vm.case(state, b"tcp", True))
        for point in ("register", "date", "writer", "second", "double"):
            cases.append(vm.case(state, b"tcp", True, point))
    return dict(cases=cases, instructions=vm.steps, distinct=len(vm.seen))
