"""Interpreted #115 HTTP client: constructor, send future and request-head encoder.

The pinned ELF is read as data by tools/x86_115.py and never executed. The functions in REAL run as
#115 code. Every other callee is a scripted boundary and is listed in SCRIPTED.
"""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

NEW, SEND, ENCODE = 0x15A02D0, 0x2AE7FD0, 0x2E7A850
SUFFIX = 0x154AFA0
URI_FROM_STRING, HEADER = 0x2ACBE70, 0x2ACC1C0

ALLOC, FREE = 0x6355830, 0x635DE30
SCRIPTED = {
    ALLOC: "allocate", FREE: "release",
    0x475C2E0: "native-tls connector build", 0x475BE00: "connector builder release",
    0x15C86F0: "hyper Builder::build",
    0x141E3A0: "alloc::fmt::format", 0x5C9B830: "print to stdout",
    0x1629690: "Utc::now", 0x5C842E0: "Instant::now", 0x5C84210: "Instant difference",
    0x15ED960: "seconds to Duration", 0x5CF2B50: "timer handle",
    0x2D3DD50: "request JSON writer", 0x15A05E0: "URL origin", 0x5D09410: "Url::parse",
    0x167FA70: "str Display", 0x2B115E0: "hyper Client::request",
    0x5CE94C0: "Sleep::poll", 0x2AC7DF0: "sleep and response future release",
    0x2B69280: "timed body read poll", 0x2AA2F90: "body read release",
    0x2A02660: "anyhow from hyper::Error", 0x2A02000: "anyhow from String",
    0x141CA00: "String::from_utf8_lossy", 0x1680C30: "Result::unwrap failure",
    0x2AC8130: "request state release", 0x2AC7100: "call state release", 0x2ABEE70: "response release",
    0x2A9F960: "client release", 0x2AB23D0: "signed action release",
}
NAMES = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DFB50: "memcmp"}
REAL = {
    NEW, 0x15AE6E0, SEND, ENCODE, SUFFIX, URI_FROM_STRING, HEADER,
    0x2B41590, 0x2AAE2F0, 0x2AC9D20, 0x2ACA2A0, 0x2ACB330, 0x2ACB6E0,             # error text, header map
    0x2E4F160, 0x2E4F8B0, 0x2E4FC70, 0x2E552F0, 0x2E54540,                        # Uri
    0x2E51370, 0x2E51860, 0x2E54310, 0x2E54970, 0x2E54DC0, 0x23249B0,             # header names and values
    0x161BC50, 0x161BCE0, 0x161BEC0, 0x161C4C0, 0x161C620, 0x161C9D0, 0x161D1F0, 0x161DA20, 0x161DAD0, 0x161DBC0,  # bytes
    0x2E767B0, 0x2E768F0, 0x2E76950, 0x2E77AA0, 0x2E7F650, 0x2E7FCD0, 0x2E80650, 0x2E811C0, 0x2E81600, 0x2E81A90,
    0x2E971D0, 0x1680500,                                                         # head writer, fmt::write
}


STATE, CLIENT = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x800
FAKE, BUMP = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x40000
POLL_REQUEST = 0xF1000000
FAST_WRITE = 0x6459980  # fmt::Write table of the head encoder's writer
NICHE = 1 << 63
# The task budget lives behind the FS segment, which the interpreter has not: these two
# instructions (first poll and later polls) read its state byte. `mov r15d, 2`, of the same length,
# stands in for them: the state "destroyed", in which no budget is counted.
BUDGET = {at + i: b for at in (0x2AE947E, 0x2AE9052) for i, b in enumerate(bytes.fromhex("41bf02000000"))}


class Stop(Exception):
    pass


def load():
    """The pinned ELF with its RELATIVE relocations applied, as the loader leaves it at base 0."""
    blob = X.BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != X.SHA256:
        raise X.EvidenceError("target digest")
    image = X.Image(blob)
    memory = bytearray(blob)
    for slot, target in image.relative().items():
        struct.pack_into("<Q", memory, image.offset(slot), target)
    image.blob = bytes(memory)
    return image


class Native:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = X.Machine(image, {**BUDGET, **(patches or {})})
        m.step_limit = 2_000_000
        self.relative = image.relative()
        for slot, name in self.names():
            m.memory.statics[slot] = 0xF0000000 + slot
            m.slots[0xF0000000 + slot] = self.memcmp if name == "memcmp" else self.memcpy
        # tracing: no subscriber, no log; both callsite caches say "never"
        for flag in (0x64F2CD8, 0x64F2CC0, 0x64F2BA0, 0x64F2BB8):
            m.memory.statics[flag] = 0
        m.memory.statics[0x64FEE60] = 5  # MAX_LEVEL off
        m.memory.statics[0x64F01A8] = 0  # the once cell of the log name is ready
        m.memory.statics[0x64F0198] = self.pair(FAKE, 4)
        m.real = frozenset(REAL)
        for va in SCRIPTED:
            hook = getattr(self, "f_%x" % va)
            m.calls[va] = hook
            m.slots[va] = hook
        m.slots[POLL_REQUEST] = self.poll_request
        self.reset()

    @staticmethod
    def pair(a, b):
        return a | b << 64

    def names(self):
        """GLOB_DAT slots of the three memory functions."""
        symbols, strings = self.image.named[".dynsym"]["offset"], self.image.named[".dynstr"]["offset"]
        for slot, _, _, symbol in self.image.relocations():
            if slot in NAMES:
                at = strings + struct.unpack_from("<I", self.image.blob, symbols + 24 * symbol)[0]
                name = self.image.blob[at:self.image.blob.index(b"\0", at)].decode()
                if name != NAMES[slot]:
                    raise X.EvidenceError("slot %#x is %r" % (slot, name))
                yield slot, name

    def reset(self):
        self.m.memory.reset()
        self.cursor, self.live, self.log = BUMP, {}, []
        self.put(FAKE, b"NAME")

    # memory
    def get(self, at, width=8):
        return self.m.memory.read(at, width)

    def raw(self, at, size):
        return self.m.memory.bytes_at(at, size) if size else b""

    def put(self, at, data):
        self.m.memory.put_bytes(at, data)

    def words(self, at, *values):
        self.put(at, struct.pack("<%dQ" % len(values), *values))

    def take(self, size):
        if not 0 < size < 1 << 20:
            raise X.Halt("allocation of %d" % size)
        at, self.cursor = self.cursor, (self.cursor + size + 15) & ~15
        self.live[at] = size
        return at

    def string(self, at, data):
        """Write an owned String {capacity, pointer, length}."""
        owner = self.take(len(data)) if data else 1
        if data:
            self.put(owner, data)
        self.words(at, len(data), owner, len(data))

    def text(self, at):
        return self.raw(self.get(at + 8), self.get(at + 16))

    def reg(self, name):
        return self.m.regs[name]

    def ret(self, value, second=None):
        self.m.regs[X.RAX] = value
        if second is not None:
            self.m.keep_rdx, self.m.regs[X.RDX] = True, second

    def memcpy(self, m):
        if self.reg(X.RDX):
            m.memory.copy(self.reg(X.RDI), self.reg(X.RSI), self.reg(X.RDX))
        self.ret(self.reg(X.RDI))

    def memcmp(self, m):
        a, b = (self.raw(self.reg(r), self.reg(X.RDX)) for r in (X.RDI, X.RSI))
        self.ret(((a > b) - (a < b)) & 0xFFFFFFFF)

    # formatting
    def render(self, template, args):
        """Render the packed template bytes of core::fmt::Arguments for the argument kinds seen here."""
        out, index = b"", 0
        while True:
            op = self.get(template, 1)
            template += 1
            if op == 0:
                return out
            if op == 0xC0:
                out += self.argument(self.get(args + 16 * index), self.get(args + 16 * index + 8))
                index += 1
            elif op < 0x80:
                out += self.raw(template, op)
                template += op
            else:
                raise X.Halt("template byte %#x" % op)

    def arguments(self, template, args):
        if args & 1:
            return self.raw(template, args >> 1)
        return self.render(template, args)

    def argument(self, value, kind):
        if kind in (0x2A5E310, 0x15433A0):              # String
            return self.text(value)
        if kind == 0x24A7C50:                           # &str
            return self.raw(self.get(value), self.get(value + 8))
        if kind == 0x2600610:                           # Arguments
            return self.arguments(self.get(value), self.get(value + 8))
        if kind == 0x2600890:                           # &String
            return self.text(self.get(value))
        if kind == 0x2E41FB0:                           # chrono DelayedFormat
            return b"<time>"
        if kind == 0x5CE9840:                           # tokio Elapsed
            return b"deadline has elapsed"
        if kind == 0x5D00090 or kind == 0x167F710:
            return self.raw(self.get(value), self.get(value + 8))
        raise X.Halt("format function %#x" % kind)

    # scripted callees
    def f_6355830(self, m):
        self.ret(self.take(self.reg(X.RDI)))

    def f_635de30(self, m):
        if self.live.pop(self.reg(X.RDI), None) != self.reg(X.RSI):
            raise X.Halt("release of an unknown owner or size")

    def f_475c2e0(self, m):
        self.builder = self.raw(self.reg(X.RSI), 0x48)
        self.words(self.reg(X.RDI), NICHE + 6, 0xC0DE, 0x000001)

    def f_475be00(self, m):
        pass

    def f_15c86f0(self, m):
        self.settings = self.raw(self.reg(X.RSI), 0xA8)
        at = self.reg(X.RDX)
        self.connector = self.raw(at, 0x20)
        self.config = self.raw(self.get(at) + 0x10, 0x90)
        self.ret(self.reg(X.RDI))

    def f_141e3a0(self, m):
        text = self.arguments(self.reg(X.RSI), self.reg(X.RDX))
        self.formats.append(text.decode())
        self.string(self.reg(X.RDI), text)

    def f_5c9b830(self, m):
        self.printed.append(self.arguments(self.reg(X.RDI), self.reg(X.RSI)).decode())

    def f_1629690(self, m):
        self.put(self.reg(X.RDI), bytes(12))

    def f_5c842e0(self, m):
        self.ret(1000, 0)

    def f_5c84210(self, m):
        self.words(self.reg(X.RDI), 0, 0)

    def f_15ed960(self, m):
        self.seconds.append(struct.unpack("<d", struct.pack("<Q", m.xmm[0] & X.MASK[8]))[0])
        self.ret(int(self.seconds[-1]), 0)

    def f_5cf2b50(self, m):
        handle = self.take(0x300)
        self.put(handle, bytes(0x300))
        self.ret(0, handle)

    def f_2d3dd50(self, m):
        out = self.get(self.reg(X.RSI))
        self.f_free(self.get(out + 8), self.get(out))
        self.string(out, self.body)
        self.ret(0)

    def f_free(self, at, size):
        if self.live.pop(at, None) != size:
            raise X.Halt("writer buffer")

    def f_15a05e0(self, m):
        url = self.raw(self.reg(X.RSI), self.reg(X.RDX)).decode()
        self.string(self.reg(X.RDI), "/".join(url.split("/")[:3]).encode())

    def f_5d09410(self, m):
        out = self.reg(X.RDI)
        self.put(out, bytes(0x58))
        self.string(out, self.raw(self.reg(X.RDX), self.reg(X.RCX)))

    def f_167fa70(self, m):
        """Plain text to the formatter's writer: a String, or the head encoder's fixed Vec."""
        formatter, data = self.reg(X.RDI), self.raw(self.reg(X.RSI), self.reg(X.RDX))
        writer = self.get(formatter)
        if self.get(formatter + 8) == FAST_WRITE:
            writer = self.get(writer)
            room, at, used = struct.unpack("<3Q", self.raw(writer, 24))
            if used + len(data) > room:
                raise X.Halt("head buffer")
            self.put(at + used, data)
            self.words(writer + 16, used + len(data))
        else:
            self.string(writer, self.text(writer) + data)
        self.ret(0)

    def f_2b115e0(self, m):
        self.request = self.raw(self.reg(X.RSI), 0x110)
        self.sent_with = self.reg(X.RDI)
        vtable = self.take(0x20)
        self.words(vtable, 0, 8, 8, POLL_REQUEST)
        self.ret(self.take(8), vtable)

    def poll_request(self, m):
        out, step = self.reg(X.RDI), self.steps.pop(0)
        self.events.append("request")
        if step == "pending" or step == "late":
            self.late = step == "late"
            self.words(out, 4)
        elif step == "error":
            self.words(out, 3, 0xE44)
        else:
            self.words(out, 0)
            self.put(out + 8, bytes(0x90))
            self.put(out + 0x68, struct.pack("<H", self.status))

    def f_5ce94c0(self, m):
        self.ret(int(not self.late))  # Ready = 0

    def f_2ac7df0(self, m):
        self.events.append("release request")

    def f_2b69280(self, m):
        out, step = self.reg(X.RDI), self.steps.pop(0)
        self.events.append("body")
        if step == "pending":
            self.words(out, 2)
        elif step == "late":
            self.words(out, 1)
        elif step == "error":
            self.words(out, 0, 0, 0xE44)
        else:
            vtable = self.take(0x28)
            self.words(vtable, 0, 0, 0, 0, POLL_REQUEST + 8)
            self.m.slots[POLL_REQUEST + 8] = lambda m: None
            at = self.take(len(self.reply) or 1)
            self.put(at, self.reply)
            self.words(out, 0, vtable, at, len(self.reply), 0)

    def f_2aa2f90(self, m):
        self.events.append("release body")

    def f_2a02660(self, m):
        self.failure = "hyper::Error"
        self.ret(0xE55)

    def f_2a02000(self, m):
        self.failure = self.text(self.reg(X.RDI)).decode()
        self.ret(0xE55)

    def f_141ca00(self, m):
        data = self.raw(self.reg(X.RSI), self.reg(X.RDX)).decode("utf-8", "replace").encode()
        self.string(self.reg(X.RDI), data)

    def f_1680c30(self, m):
        message = self.raw(self.reg(X.RDI), self.reg(X.RSI)).decode()
        raise Stop("%s at %s: %s" % (message, self.location(self.reg(X.R8)), self.failure))

    def location(self, at):
        name = self.relative[at]
        text = self.raw(name, 64).split(b"\0")[0].decode()
        return "%s:%d:%d" % (text, self.get(at + 16, 4), self.get(at + 20, 4))

    def drop(self, m):
        pass

    f_2ac8130 = f_2ac7100 = f_2abee70 = f_2a9f960 = f_2ab23d0 = drop

    # entry points
    def new_client(self, retry):
        self.reset()
        self.m.run(NEW, {X.RDI: CLIENT, X.RSI: retry})
        return struct.unpack("<d", self.raw(CLIENT + 0xB8, 8))[0], self.get(CLIENT + 0xC0, 1)

    def send(self, chain, body, steps, reply=b"", status=200):
        """Poll the send future until it ends; returns "ready", or the panic text."""
        self.reset()
        self.formats, self.printed, self.seconds, self.events = [], [], [], []
        self.body, self.steps, self.reply, self.status = body, list(steps), reply, status
        self.late, self.failure = False, None
        self.put(STATE + 0x6F8, bytes([chain, 0]))
        try:
            while True:
                pending = self.m.run(SEND, {X.RDI: STATE, X.RSI: FAKE + 0x40}) & 0xFF
                if not pending:
                    return "ready"
                self.events.append("wait")
        except Stop as stop:
            return str(stop)

    def head(self, host, target):
        """Head bytes for the captured request: Host added and URI cut to its origin form by the #115
        Builder functions, then ENCODE. The length is that of the captured body."""
        parts, out, name, value = (FAKE + 0x4000 + 0x400 * i for i in range(4))
        self.put(parts, self.request[:0xE0])
        self.put(name, b"host")
        self.put(value, host)
        self.m.run(HEADER, {X.RDI: out, X.RSI: parts, X.RDX: name, X.RCX: 4, X.R8: value, X.R9: len(host)})
        self.string(value, target)
        self.m.run(URI_FROM_STRING, {X.RDI: parts, X.RSI: out, X.RDX: value})
        if self.get(parts) == 3:
            raise X.Halt("request builder refused")
        kind, table, _, length = struct.unpack_from("<4Q", self.request, 0xE0)
        if kind:
            raise X.Halt("body is not one block")
        length = length if table else 0
        call, method, dst = FAKE + 0x5000, FAKE + 0x5040, FAKE + 0x5080
        self.words(call, 0 if length else 2, length, parts, method, 0)
        self.put(method, bytes([11]))
        self.words(dst, 0x4000, self.take(0x4000), 0)
        self.m.run(ENCODE, {X.RDI: FAKE + 0x50C0, X.RSI: call, X.RDX: dst})
        return self.text(dst), length
