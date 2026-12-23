"""Interpret two #115 FDEs against synthetic files and injected external outcomes."""
import struct

from byte_progress import require
from x86_115 import HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8

START, END, REMOVE = 0x1546000, 0x1546373, 0x1502B80
MEMCPY, UNLINK, ERRNO, DROP, EXCEPTION = range(0x70000001, 0x70000006)
OUT, SRC, DIRECTORY, PREVIOUS, HOURLY, ERROR, TABLE, NUMBER = (
    HEAP_BASE + 512*i for i in range(1, 9))
OLD, NEW = bytes(range(80)), bytes(reversed(range(80)))
ABSENT = struct.pack("<Q", 1 << 63) + OLD[8:]
DAY = (2024 << 13) | (60 << 4) | 6
TOKEN = bytes(range(48))
ERR = (13 << 32) | 2
STATE = 0x64F01D8


class Fault(Exception):
    pass


class Stop(Exception):
    pass


class Switch(Machine):
    def __init__(self, im, sites):
        super().__init__(im)
        self.sites = sites
        self.real = {REMOVE}
        self.calls = {0x154F2A0: Switch.close, 0x154F5B0: Switch.unregister,
                      0x150C590: Switch.io_drop, 0x63F0A50: Switch.resume,
                      0x5C78ED0: Switch.long, 0x14CBDD0: Switch.error}
        self.slots = {
            0x1629690: Switch.now, 0x1567AD0: Switch.hour, 0x141E3A0: Switch.format,
            0x14C3B30: Switch.writer, 0x1500D20: Switch.is_file, 0x5C9C810: Switch.metadata,
            0x635DE30: Switch.free, 0x1680C30: Switch.unwrap, 0x1680CAB: Switch.abort,
            0x167E030: Switch.cstr, 0x5C87D50: Switch.once, MEMCPY: Switch.copy,
            UNLINK: Switch.unlink, ERRNO: Switch.errno, DROP: Switch.error_drop,
        }
        self.memory.statics = {slot: im.relative()[slot] for slot in (
            0x64E0990, 0x64E0F58, 0x64E0B68, 0x64E0B70, 0x64DF6E8, 0x64E0020,
            0x64E0950, 0x64E0930, 0x64E0A28, 0x64DF4A0, 0x64DF6A0, 0x64DF4C0,
            0x64E0A30, 0x64DF4B0, 0x64DF9F0)}
        self.memory.statics.update({0x64DF508: MEMCPY, 0x64E0A38: UNLINK, 0x64DFFC8: ERRNO})

    def event(self, label):
        self.events.append(label)
        if label == self.fault or (self.fault == "double" and label in ("old", "new")):
            raise Fault

    def now(self):
        self.event("now")
        self.memory.put_bytes(self.regs[RDI], self.clock)

    def hour(self):
        require(self.memory.bytes_at(self.regs[RDI], 12) == self.clock, "same clock")
        self.event("hour")
        self.regs[RAX] = self.h

    def format(self):
        m = self.memory
        fmt = self.regs[RSI]
        if fmt == 0x43B857:
            self.event("message")
            dst, value = HOURLY, b"synthetic removal failure"
        else:
            a, b, c, d = struct.unpack("<4Q", m.bytes_at(self.regs[RDX], 32))
            require((m.read(a, 8), m.read(a+8, 8), b, m.read(c, 4), d) ==
                    (DIRECTORY, self.n, 0x15EBBA0, DAY, 0x150CE90), "path arguments")
            if fmt == 0x43AA84:
                self.event("daily")
                dst, value = PREVIOUS, self.previous
            else:
                x, y = struct.unpack("<2Q", m.bytes_at(self.regs[RDX]+32, 16))
                require((fmt, m.read(x, 1), y) == (0x43AB07, self.h, 0x150CF50), "hour format")
                self.event("hourly")
                dst, value = HOURLY, self.hourly
        m.put_bytes(dst, value)
        m.put_bytes(self.regs[RDI], struct.pack("<3Q", len(value), dst, len(value)))

    def writer(self):
        m = self.memory
        require(m.read(self.regs[RSI]+8, 8) == HOURLY, "writer path")
        self.event("prepare")
        m.put_bytes(self.regs[RDI], NEW)

    def close(self):
        require(self.regs[RDI] == SRC+72, "writer address")
        self.event({OLD: "old", NEW: "new"}[self.memory.bytes_at(SRC+72, 80)])

    def is_file(self):
        require((self.regs[RDI], self.regs[RSI]) == (PREVIOUS, self.n+9), "checked path")
        require(self.memory.bytes_at(SRC+72, 80) == NEW, "installed before lookup")
        self.event(("check", "recheck", "survives")[self.probes])
        value = (self.kind != "missing", self.kind != "race", self.kind == "denied")[self.probes]
        self.regs[RAX] = int(value)
        self.probes += 1

    def metadata(self):
        require((self.regs[RSI], self.regs[RDX]) == (PREVIOUS, self.n+9), "metadata path")
        self.event("stat")
        p = self.regs[RDI]
        failed = self.kind == "stat-error"
        self.memory.write(p, 4, 2 if failed else 0)
        self.memory.write(p+8, 8, ERR)
        self.memory.write(p+80, 8, self.size)

    def copy(self):
        dst, src, n = (self.regs[i] for i in (RDI, RSI, RDX))
        if dst == OUT:
            require((src, n) == (SRC, 176), "output copy")
            self.event("move")
        else:
            require((src, n) == (PREVIOUS, self.n+9), "path copy")
            self.event("short")
        self.memory.copy(dst, src, n)
        self.regs[RAX] = dst

    def cstr(self):
        p, base, size = (self.regs[i] for i in (RDI, RSI, RDX))
        require(self.memory.bytes_at(base, size) == self.previous+b"\0", "terminated path")
        self.memory.write(p, 1, 0)
        self.memory.write(p+8, 8, base)

    def unlink(self):
        require(self.memory.bytes_at(self.regs[RDI], self.n+10) == self.previous+b"\0", "unlink")
        self.event("unlink")
        self.regs[RAX] = 0xFFFFFFFF if self.kind in ("gone", "denied") else 0

    def errno(self):
        self.event("errno")
        self.regs[RAX] = NUMBER

    def long(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX], self.regs[RCX]) ==
                (PREVIOUS, self.n+9, 1, 0x5CAD750), "long path call")
        self.event("long")
        self.regs[RAX] = ERR if self.kind in ("gone", "denied") else 0

    def once(self):
        require(self.regs[RDI] == STATE and self.regs[RSI] == 1, "arguments cache")
        self.event("once")
        self.memory.statics[STATE] = 0

    def error(self):
        require(self.memory.read(self.regs[RDI]+8, 8) == HOURLY, "error message")
        self.event("wrap")
        self.regs[RAX] = ERROR

    def io_drop(self):
        require(self.memory.read(self.regs[RDI], 8) == ERR, "I/O error")
        self.event("io-drop")

    def unwrap(self):
        require((self.regs[RDI], self.regs[RSI], self.memory.read(self.regs[RDX], 8),
                 self.regs[RCX], self.regs[R8]) ==
                (0x467008, 43, ERROR, 0x63FDDD8, 0x63FDBF0), "unwrap arguments")
        self.events.append("unwrap")
        raise Fault

    def error_drop(self):
        require(self.regs[RDI] == ERROR, "error owner")
        self.event("error-drop")

    def free(self):
        p, n, flags = (self.regs[i] for i in (RDI, RSI, RDX))
        require(flags == 0 and (p, n) in ((DIRECTORY, self.n), (PREVIOUS, self.n+9)),
                "deallocation")
        self.event("free-dir" if p == DIRECTORY else "free-path")

    def unregister(self):
        require(self.memory.bytes_at(self.regs[RDI], 48) == TOKEN, "token")
        self.event("release")

    def abort(self):
        self.events.append("abort")
        raise Stop

    def resume(self):
        require(self.regs[RDI] == EXCEPTION, "exception identity")
        self.events.append("resume")
        raise Stop

    def step(self, row):
        sp = self.regs[RSP]
        if row.va == 0x1546249:
            p = self.regs[RAX]
            require(p == sp+168, "removal return slot")
            if self.kind == "denied":
                require((self.memory.read(p, 1), self.memory.read(p+8, 8)) == (1, ERROR),
                        "removal error")
                self.events.append("err")
            else:
                present = self.kind != "race"
                require(self.memory.read(p, 2) == int(present) << 8, "initial presence flag")
                self.events.append("true" if present else "false")
        try:
            return super().step(row)
        except Fault:
            site, = [s for s in self.sites if s["start"] < row.next <= s["end"]]
            require(site["landing"] is not None, "cleanup site")
            self.regs[RSP], self.regs[RAX] = sp, EXCEPTION
            return site["landing"]

    def case(self, kind="empty", n=14, h=0, fault=None, writer=True, cold=False, size=0):
        self.fault, self.kind, self.events = fault, kind, []
        self.h, self.n, self.size, self.probes = h, n, size, 0
        m = self.memory
        m.reset(4608)
        m.statics[STATE] = 3 if cold else 0
        m.write(ERROR, 8, TABLE)
        m.write(TABLE, 8, DROP)
        m.write(NUMBER, 4, 13)
        self.clock = struct.pack("<3I", DAY, h*3600, 123)
        directory = b"x"*n
        self.previous = directory + b"/20240229"
        self.hourly = directory + b"/hourly/20240229/" + str(h).encode()
        m.put_bytes(DIRECTORY, directory)
        prefix = struct.pack("<3Q", n, DIRECTORY, n) + TOKEN
        stamp = struct.pack("<3I", DAY-16, 86399, 900)
        tail = b"\x01" + bytes([h]) + b"\x01" + b"\x38"*5
        old = prefix + (OLD if writer else ABSENT) + struct.pack("<I", DAY-16) + stamp
        m.put_bytes(SRC, old + b"\x00\x17" + tail[2:])
        before = m.bytes_at(OUT, 176)
        steps = self.steps
        try:
            result = self.run(START, {RDI: OUT, RSI: SRC})
        except Stop:
            result = None
        expected = ["now", "hour", "daily", "hourly", "prepare"]
        if writer:
            expected.append("old")
        expected.append("check")
        if kind != "missing":
            expected.append("stat")
            if kind == "stat-error":
                expected.append("io-drop")
            elif size == 0:
                expected.append("recheck")
                if kind == "race":
                    expected.append("false")
                else:
                    short = n+9 < 384
                    expected += ["short", "unlink"] if short else ["long"]
                    if kind in ("gone", "denied"):
                        if short:
                            expected.append("errno")
                        if cold:
                            expected.append("once")
                        expected.append("survives")
                        if kind == "denied":
                            expected += ["message", "wrap", "io-drop", "err", "unwrap", "error-drop"]
                        else:
                            expected += ["io-drop", "true"]
                    else:
                        expected.append("true")
        if fault:
            point = "old" if fault == "double" else fault
            expected = expected[:expected.index(point)+1]
        if fault or kind == "denied":
            if "hourly" in expected:
                expected.append("free-path")
            if "old" in expected or "check" in expected:
                expected.append("new")
            elif writer:
                expected.append("old")
            expected += ["abort"] if fault == "double" else ["free-dir", "release", "resume"]
            require(result is None and m.bytes_at(OUT, 176) == before, "unwound output")
        else:
            expected += ["move", "free-path"]
            require(result == OUT and m.bytes_at(OUT, 176) ==
                    prefix + NEW + struct.pack("<I", DAY) + stamp + tail, "returned stream")
        require(self.events == expected, f"events {self.events} vs {expected}")
        return dict(kind=kind, directory_length=n, hour=h, writer=writer, size=size, cold=cold,
                    fault=fault, events=self.events, instructions=self.steps-steps)


def exercise(im, sites):
    vm = Switch(im, sites)
    cases = [vm.case(n=n, h=h, writer=w) for n in (14, 374, 375) for h in (0, 23)
             for w in (False, True)]
    for n in (374, 375):
        for k in ("gone", "denied"):
            for cold in (False, True):
                cases.append(vm.case(k, n=n, cold=cold))
    for k in ("missing", "stat-error", "race"):
        cases.append(vm.case(k))
    for size in (1, 1 << 32, (1 << 63)-1):
        cases.append(vm.case("nonempty", size=size))
    for point in ("now", "hour", "daily", "hourly", "prepare", "old", "double", "check", "stat"):
        cases.append(vm.case(fault=point))
    return dict(cases=cases, instructions=vm.steps, distinct=len(vm.seen))
