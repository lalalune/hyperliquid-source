"""Interpret the #115 log constructor offline, including both release paths."""
import itertools
import struct

from byte_progress import require
from x86_115 import HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8

START, OFFSET, TABLE, SETTINGS = 0x15A6510, 0x1629FB0, 0x1553530, 0x15AC260
SRC, OUT, TOKEN = (HEAP_BASE + i * 256 for i in (1, 2, 3))
DAY = (2024 << 13) | (60 << 4) | 6  # Feb 29, year starts after Sunday
NIL, EXCEPTION = 1 << 63, 0x7E11
CONFIG = bytes(range(80))


class Fault(Exception):
    pass


class End(Exception):
    pass


class Open(Machine):
    def __init__(self, image, sites, patches=None):
        super().__init__(image, patches)
        self.sites = sites
        self.real = {OFFSET, TABLE, SETTINGS}
        self.calls = {0x15A3B90: Open.configure, 0x63F0A50: Open.resume}
        rel = image.relative()
        self.memory.statics = {s: rel[s] for s in (
            0x64E0990, 0x64E0AB8, 0x64E1488, 0x64DF770, 0x64DF6A0,
            0x64DF4C0, 0x64DF4A0, 0x63FFD10)}
        self.slots = {0x1629690: Open.clock, 0x474F6A0: Open.register,
                      0x1680BD0: Open.expect, 0x1680C30: Open.unwrap,
                      0x1680CAB: Open.abort, 0x635DE30: Open.release}

    def clock(self):
        self.events.append("clock")
        if self.fault == "clock":
            raise Fault
        # A zero word is only a synthetic invalid-date control.
        day = 0 if self.fault == "date" else DAY
        self.memory.put_bytes(self.regs[RDI], struct.pack("<III", day, 86399, 999999999))

    def configure(self):
        require(self.regs[RSI] == SRC and self.regs[RDX] == DAY, "configuration args")
        self.events.append("configure")
        if self.fault == "configure":
            raise Fault
        self.memory.put_bytes(self.regs[RDI], CONFIG)

    def register(self):
        require(self.memory.bytes_at(self.regs[RDI], 80) == CONFIG, "registration args")
        self.events.append("register")
        if self.fault == "register":
            raise Fault
        self.regs[RAX] = TOKEN if self.fault == "ok" else 0

    def expect(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX]) ==
                (0x465AB7, 43, 0x63FC160), "date diagnostic")
        self.events.append("expect")
        raise Fault

    def unwrap(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RCX], self.regs[R8]) ==
                (0x468B3F, 43, 0x63FFE60, 0x63FFD30), "registration diagnostic")
        self.events.append("unwrap")
        raise Fault

    def release(self):
        self.freed.append([self.regs[RDI], self.regs[RSI], self.regs[RDX]])

    def resume(self):
        require(self.regs[RDI] == EXCEPTION, "exception identity")
        self.events.append("resume")
        raise End

    def abort(self):
        self.events.append("abort")
        raise End

    def step(self, row):
        sp = self.regs[RSP]
        try:
            if row.va == OFFSET:
                require(self.regs[RDX] == 0, "UTC offset")
            elif row.va == SETTINGS:
                require(self.regs[RDI] == SRC, "settings cleanup")
                self.events.append("settings")
            elif row.va == 0x15A6654:
                self.events.append("table")
                if self.fault == "double":
                    raise Fault
            return super().step(row)
        except Fault:
            entries = [x for x in self.sites if x["start"] < row.next <= x["end"]]
            if len(entries) != 1:
                raise
            entry = entries[0]
            require(entry["landing"] is not None, "missing landing pad")
            self.regs[RSP], self.regs[RAX] = sp, EXCEPTION
            return entry["landing"]

    def case(self, enabled, caps, fault):
        self.memory.reset(2048)
        self.events, self.freed, self.fault = [], [], fault
        expected = []
        for i, cap in enumerate(caps):
            addr = HEAP_BASE + 1024 + i * 128
            if cap not in (NIL, 0):
                expected.append([addr, cap, 0])
            self.memory.put_bytes(SRC + i * 24, struct.pack("<QQQ", cap, addr, 0))
        self.memory.put_bytes(SRC + 72, struct.pack("<IBBBB", 7, enabled, not enabled, 2, 0))
        settings = self.memory.bytes_at(SRC, 80)
        poison = self.memory.bytes_at(OUT, 136)
        before = self.steps
        try:
            result = self.run(START, {RDI: OUT, RSI: SRC})
        except End:
            result = None
        if fault == "ok":
            require(self.events == ["clock", "configure", "register"] and not self.freed,
                    "successful calls")
            require(result == OUT and self.memory.bytes_at(OUT, 80) == settings
                    and self.memory.read(OUT + 80, 8) == TOKEN
                    and self.memory.read(OUT + 128, 4) == DAY, "published fields")
            # Neither padding nor the inactive variant's payload is constrained.
            table = struct.pack("<5Q", 0x450150, 0, 0, 0, 0) if enabled else bytes(8)
            require(self.memory.bytes_at(OUT + 88, len(table)) == table, "throttle")
        else:
            events = ["clock"]
            if fault == "date":
                events += ["expect"]
            if fault not in ("clock", "date"):
                events += ["configure"]
            if fault in ("err", "register", "double"):
                events += ["register"]
                if fault != "register":
                    events += ["unwrap"]
                if enabled:
                    events += ["table"]
            double = fault == "double"
            events += ["abort"] if double else ["settings", "resume"]
            require(self.events == events and self.freed == ([] if double else expected),
                    "unwind order and releases")
            require(result is None and self.memory.bytes_at(OUT, 136) == poison, "partial output")
        return dict(events=self.events, steps=self.steps-before, releases=len(self.freed))


def exercise(image, sites):
    m = Open(image, sites)
    rows = []
    for enabled in (False, True):
        faults = ["ok", "date", "clock", "configure", "register", "err"]
        if enabled:
            faults.append("double")
        for fault in faults:
            cases = [m.case(enabled, caps, fault) for caps in itertools.product((NIL, 0, 17), repeat=3)]
            rows.append(dict(throttle=enabled, outcome=fault, events=cases[0]["events"],
                             cases=len(cases), steps=sum(c["steps"] for c in cases),
                             releases=sum(c["releases"] for c in cases)))
    return dict(cases=sum(c["cases"] for c in rows), steps=m.steps, distinct=len(m.seen), rows=rows)
