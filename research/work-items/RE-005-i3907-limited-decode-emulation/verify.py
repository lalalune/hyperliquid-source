#!/usr/bin/env python3
"""RE-005 #3907: the 12 bounded-decode entries of #115 run whole, with and without tokio's block_in_place.

An entry takes (result, bytes, length, limit, blocking). It reads the clock, decodes the slice under the limit with a
fresh counter, reads the clock again and drops the unread suffix and the elapsed time. With `blocking` set, the decoding
goes through tokio's block_in_place, and every entry holds the decoding body three times: called directly, called
because the thread is outside a runtime, and called with the runtime entry of the thread put aside. This packet runs
all three on the same inputs and compares each with the bare decoder that the entry calls.

  lower   0x26fe940 0x26ff210 0x26ff830 0x2700010 0x27005e0
  upper   0x5860970 0x5860a90 0x5860bb0 0x5860cd0 0x5860e10 0x58606f0 0x5860830, each with its own block_in_place

Thread-local storage is modelled: the initial image is the one of the target's PT_TLS segment, and x86_115 is told how to
decode the fs prefix. The harnesses of RE-005-i3907-message-decode-emulation, RE-005-i3907-page-request-codec-emulation
and RE-005-i3907-greeting-encode-emulation are imported after checking their digests. The ELF is read as data after its
SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-limited-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-limited-decode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

PACKETS = {
    "MS": ("RE-005-i3907-message-decode-emulation", "6b9998e87e6229d4f33253cd20ea54f891d179e85d4e78bf25f834973cf15cde"),
    "PR": ("RE-005-i3907-page-request-codec-emulation", "468bcfe887bb83e2660609d066753b3e1277b17dfcb70b9f83aa74c0ab2a1ea5"),
    "GE": ("RE-005-i3907-greeting-encode-emulation", "4256a94a8febcbbd250da53b464a8d430d81e416a360217a80bb5c751f078d1b"),
}


def load(name):
    folder, digest = PACKETS[name]
    path = ROOT / "research/work-items" / folder / "verify.py"
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit("harness digest changed: %s" % path)
    spec = importlib.util.spec_from_file_location("i3907_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PR, GE, MS = load("PR"), load("GE"), load("MS")  # MS last: its driver is the one that worker processes find by name
GR, BS, BH, KM = MS.GR, MS.BS, MS.BH, MS.KM

# fs prefix ---------------------------------------------------------------------------------------------
FS = X.HEAP_BASE + 0x300000  # thread pointer, above everything the harnesses use
plain_decode = X.decode


def decode_fs(read, va):
    if read(va, 1)[0] != 0x64:
        return plain_decode(read, va)
    row = plain_decode(lambda at, n: read(at + 1, n), va)
    for side in ("a", "b"):
        operand = getattr(row, side)
        if operand and operand[0] == "m":
            _, base, index, scale, disp, rip = operand
            if rip:
                raise X.EvidenceError("fs with rip at %#x" % va)
            setattr(row, side, ("m", base, index, scale, disp + FS, False))
    row.size += 1
    row.next += 1
    return row


X.decode = decode_fs

# tokio's context of a thread, as the entries and tokio's own functions address it ------------------------
CONTEXT = FS - 0x1130
SCHEDULER, BUDGET, RUNTIME, STATE = CONTEXT + 0x28, CONTEXT + 0x44, CONTEXT + 0x46, CONTEXT + 0x48
WORKER = X.HEAP_BASE + 0x320000
ONCE = 0x64F01D8  # state of the cached program arguments
NOT_ENTERED = 2
# name: (blocking, destructor state, runtime entry, scheduler context, state of ONCE, clock)
FORWARD, BACKWARD = ((10, 999_999_999), (12, 1)), ((12, 1), (10, 999_999_999))
CONTEXTS = {
    "direct": (0, None, None, False, 3, FORWARD),
    "outside": (1, 1, NOT_ENTERED, False, 0, BACKWARD),
    "first": (1, 0, NOT_ENTERED, False, 3, FORWARD),
    "entered": (1, 1, 1, False, 3, FORWARD),
    "worker": (1, 1, 1, True, 0, FORWARD),
    "current": (1, 1, 0, False, 0, FORWARD),
    "gone": (1, 2, NOT_ENTERED, False, 0, FORWARD),
}

CLOCK, REGISTER, CALL_ONCE = 0xF0002000, 0x5CA0D20, 0x5C87D50  # clock_gettime; std's registration of a destructor and Once::call
IMPORTS = {0x64E1248: CLOCK}
# entry, decoder that it calls (or the first function of the decoding body when that is inlined), decoder with the same
# result, form of the entry's result, encoder of the value
ENTRIES = {
    "greeting": (0x2700010, 0x2CE1590, 0x2CE1590, "octet", 0x58235D0),
    "abci": (0x26FE940, 0x2CEAF00, 0x2CEAF00, "niche", 0x58238A0),
    "response": (0x26FF210, 0x2E466B0, 0x2E466B0, "tag5", 0x5822F70),
    "page": (0x26FF830, 0x2CD79C0, 0x5821940, "octet", 0x232BAA0),
    "message": (0x27005E0, 0x2B6AEA0, 0x2B6AEA0, "niche7", 0x5823750),
    "request": (0x5860970, 0x5AAC6A0, 0x5AAC6A0, "octet", 0x58241F0),
    "page2": (0x5860A90, 0x5821940, 0x5821940, "octet", 0x232BAA0),
    "stream": (0x5860BB0, 0x4EFF5F0, 0x4EFF5F0, "octet", 0x5823480),
    "abci2": (0x5860CD0, 0x5821AA0, 0x5821AA0, "niche", 0x58238A0),
    "reply": (0x5860E10, 0x4E05020, 0x4E05020, "octet", 0x5823BC0),
    "response2": (0x58606F0, 0x5AAC7C0, 0x5AAC7C0, "tag5", 0x5822F70),
    "keyed": (0x5860830, 0x5821720, 0x5821720, "word", 0x58239F0),
}
IN_PLACE = {0x5860970: 0x4E4A1E0, 0x5860A90: 0x4E47570, 0x5860BB0: 0x4E49490, 0x5860CD0: 0x4E483D0, 0x5860E10: 0x4E48760,
            0x58606F0: 0x4E465A0, 0x5860830: 0x4E49110}
SLICE = (0x5821940, 0x5821720, 0x5821AA0)  # take a slice instead of a reader
ERROR_WORD = {"niche": (1 << 63) + 5, "niche7": (1 << 63) + 7, "tag5": 5, "word": 1}
SCOPE = {**{e[0]: "bounded decode, " + name for name, e in ENTRIES.items()},
         **{b: "block_in_place, " + next(n for n, e in ENTRIES.items() if e[0] == a) for a, b in IN_PLACE.items()}}
RELATIVE = {0x64E0510: REGISTER, 0x64DF9F0: CALL_ONCE}
DISCOVERED = (  # found with --discover: tokio's side of block_in_place, std's clock, decoders and encoders of the values
    0x5C842E0, 0x2CE1590, 0x5C84210, 0x2451FC0, 0x5CFC6F0, 0x5CFA9D0, 0x2452BC0, 0x5A9CAC0, 0x24529C0, 0x5AA5EC0, 0x2452DC0,
    0x5A9F460, 0x24519C0, 0x5AAA740, 0x5AAAB70, 0x5AA14C0, 0x4EFF5F0, 0x4E052F0, 0x4FB5AE0, 0x4FB5CE0, 0x5AA22A0, 0x5A9EFC0,
    0x5AA3080, 0x2CABDF0, 0x2C9CBB0, 0x57E5B20, 0x57E26B0,
)
HEADER = "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tcontext\tencoded\tcalls"
RES, RES_SIZE = MS.RES, 0x1A0
DESTRUCTOR = 0x5CDF410  # of tokio's context; each crate has its own 71-byte copy
# Panic entries: name and the register with the caller's Location.
PANICS = {0x5C9D1C0: ("access_error", X.RDI), 0x1681E40: ("subtract_overflow", X.RDI), 0x1680E80: ("panic_fmt", X.RDX)}
NOT_MULTI = "can call blocking only when running on the multi-threaded runtime"


class Machine(X.Machine):
    """Remembers tokio's context at the first instruction of the decoder."""
    watch = found = None

    def step(self, row):
        if row.va == self.watch:
            self.watch, self.found = None, self.memory.bytes_at(CONTEXT, 0x50)
        return super().step(row)


class Harness(MS.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse)
        self.m.__class__ = Machine
        self.m.real |= frozenset((*SCOPE, *DISCOVERED, *PR.SCOPE, *PR.DISCOVERED, *GE.REAL))
        for slots in (PR.RELATIVE, GE.RELATIVE, RELATIVE, IMPORTS):
            self.m.memory.statics.update(slots)
        self.m.slots.update({CLOCK: self.clock, REGISTER: self.register, CALL_ONCE: self.call_once})
        for at, (name, reg) in PANICS.items():
            self.m.slots[at] = lambda m, name=name, reg=reg: self.stop(m, name, reg)
            self.m.memory.statics.update({s: at for s, t in img.relative().items() if t == at})
        at = next(s for s in img.sections if s["name"] == ".tdata")
        tbss = next(s for s in img.sections if s["name"] == ".tbss")
        size = tbss["address"] + tbss["size"] - at["address"]
        self.template = (FS - (size + 15 & ~15), bytes(img.blob[at["offset"]:at["offset"] + at["size"]]).ljust(size, b"\0"))

    # doubles
    def clock(self, m):
        m.memory.put_bytes(m.regs[X.RSI], struct.pack("<QQ", *self.times.pop(0)))
        m.regs[X.RAX] = 0

    def register(self, m):
        code = [bytes(self.img.blob[self.img.offset(at):self.img.offset(at) + 33]) for at in (m.regs[X.RSI], DESTRUCTOR)]
        if m.regs[X.RDI] != CONTEXT or self.img.exact_fde(m.regs[X.RSI])[1] - m.regs[X.RSI] != 71 or code[0] != code[1]:
            raise X.Halt("destructor %#x of another thread local" % m.regs[X.RSI])
        self.events.append("register")

    def call_once(self, m):
        if (m.regs[X.RDI], m.regs[X.RSI]) != (ONCE, 1):
            raise X.Halt("another Once")
        self.events.append("once")

    def stop(self, m, name, reg):
        self.events.append("panic")
        path, line, column = self.img.location(m.regs[reg], self.img.relative())
        text = ""
        if name == "panic_fmt":
            pair = m.memory.read(m.regs[X.RSI], 8)
            at, size = struct.unpack("<QQ", m.memory.bytes_at(pair, 16))
            text = self.text(at, size) + " "
        raise KM.NoReturn("%s: %sat %s:%d:%d" % (name, text, "/".join(path.split("/")[-4:]), line, column))

    # runs
    def start(self, raw):
        mem = self.m.memory
        mem.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, None
        mem.put_bytes(RES, b"\x5a" * RES_SIZE)
        if raw:
            mem.put_bytes(KM.INPUT, raw)

    def finish(self, name, at_value, at_error):
        """(state, text, encoded value, allocations): the value is described by the bytes of the target's own encoder."""
        mem = self.m.memory
        if at_error is not None:
            if self.sizes:
                raise X.Halt("live allocations after an error: %s" % self.sizes)
            return "err", self.error(at_error), None, ()
        kept, sizes, self.refuse = self.events, dict(self.sizes), None
        self.events = []
        self.go("encode", ENTRIES[name][4], {X.RDI: MS.OUT, X.RSI: at_value, X.RDX: 0, X.RCX: 0})
        tag, cap, ptr, n = struct.unpack("<4Q", mem.bytes_at(MS.OUT, 32))
        if tag != 8 or n != cap or self.events != ["malloc(%d)" % cap] or self.sizes.pop(ptr) != cap or self.sizes != sizes:
            raise X.Halt("encoder result")
        self.events = kept
        return "ok", "value", mem.bytes_at(ptr, n), tuple(sizes.items())

    def bare(self, name, raw, limit):
        """The decoder below the entry, called directly."""
        _, _, decoder, form, _ = ENTRIES[name]
        self.start(raw)
        mem = self.m.memory
        try:
            if decoder in SLICE:  # word 0 or 1, or the niche of the greeting, then the value or the error
                self.go("bare", decoder, {X.RDI: RES, X.RSI: KM.INPUT, X.RDX: len(raw), X.RCX: 1, X.R8: limit})
                failed = mem.read(RES, 8) == ERROR_WORD.get(form, 1)
                out = self.finish(name, RES if form == "niche" else RES + 8, RES + 8 if failed else None)
            else:
                mem.put_bytes(KM.DEC, struct.pack("<QQQQQ", 1, limit, KM.INPUT, len(raw), 0))
                self.go("bare", decoder, {X.RDI: RES, X.RSI: KM.DEC})
                out = self.result(name)
        except KM.NoReturn as stop:
            out = "noreturn", str(stop), None, ()
        return (*out, tuple(self.events))

    def result(self, name):
        mem, form = self.m.memory, ENTRIES[name][3]
        if form == "octet":
            failed, at_error, at_value = mem.read(RES, 1) != KM.TAG_OK, RES, RES + (1 if name == "greeting" else 8)
        else:
            failed, at_error, at_value = mem.read(RES, 8) == ERROR_WORD[form], RES + 8, RES + (8 if form == "word" else 0)
        return self.finish(name, at_value, at_error if failed else None)

    def entry(self, name, context, raw, limit):
        start, inner, *_ = ENTRIES[name]
        blocking, state, runtime, worker, once, clock = CONTEXTS[context]
        mem = self.m.memory
        self.start(raw)
        at, image = self.template
        mem.put_bytes(at, image)
        mem.write(FS, 8, FS)
        if mem.read(RUNTIME, 1) != NOT_ENTERED or mem.read(STATE, 1) != 0:
            raise X.Halt("initial image of the context")
        if state is not None:
            mem.write(STATE, 1, state)
            mem.write(RUNTIME, 1, runtime)
            mem.put_bytes(BUDGET, b"\x01\x4d")
        if worker:  # a multi-thread worker whose core another block_in_place gave away
            mem.put_bytes(WORKER, struct.pack("<8Q", 1, WORKER + 0x100, 0, 0, 0, 0, 0, 0))
            mem.write(SCHEDULER, 8, WORKER)
        before = mem.bytes_at(at, FS + 8 - at)
        mem.statics[ONCE] = once
        self.times = list(clock)
        self.m.watch, self.m.found = inner, None
        returned = False
        try:
            if self.go(name, start, {X.RDI: RES, X.RSI: KM.INPUT, X.RDX: len(raw), X.RCX: limit, X.R8: blocking}) != RES:
                raise X.Halt("result pointer")
            returned = True
            out = self.result(name)
        except KM.NoReturn as stop:
            out = "noreturn", str(stop), None, ()
        after = mem.bytes_at(at, FS + 8 - at)
        i = CONTEXT - at
        if after[:i] != before[:i] or after[i + 0x50:] != before[i + 0x50:]:
            raise X.Halt("another thread local changed")
        if state is None and (after != before or any(self.img.blob[self.img.offset(pc)] == 0x64 for pc in self.m.seen)):
            raise X.Halt("the direct path uses thread-local storage")
        if returned and self.times:
            raise X.Halt("clock reads")
        show = lambda c: "-" if c is None else "%d.%d.%d.%d" % (*c[0x44:0x47], c[0x48])  # noqa: E731
        seen = "-" if state is None else ">".join(show(c) for c in (before[i:i + 0x50], self.m.found, after[i:i + 0x50]))
        return (*out, tuple(self.events)), seen


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint
UNBOUNDED = (1 << 64) - 1


def samples(b):
    block = b"\x00" + BS.signature(1) + BH.head(1, 119, 1) + varint(0) + b.qc([2, 1, 2]) + GR.proof(b)
    maps = GE.kind0(3, 0x1234, GE.hash_maps([3, 1, 2, 1], [2, 2]))
    ours, pages = GR.samples(b), PR.samples(b)
    abci = {"maps": maps, "fixed": GE.kind0(2, 5, GE.hash_fixed(((0, 1), (0xFA, 0xFB), (0x12345678, UNBOUNDED)))),
            "signatures": GE.kind0(1, 0xFA, GE.hash_signatures(2, 1)), "numbers": b"\x01" + varint(0xFB) + varint(65536) + varint(1 << 40),
            **{"unit%d" % k: bytes([k]) for k in (2, 3, 4, 5)}}
    page = {"rows": pages["page"], "end": b"\x01", "none": b"\x00\x00"}
    return {
        "greeting": {"live": b"\x00\x00\x00", "id": b"\x00\x01\x00", "abci": b"\x01\xfb\x01\x00\xfc" + bytes(4)},
        "abci": abci, "abci2": abci, "response": ours, "response2": ours, "page": page, "page2": page,
        "message": MS.samples(b), "request": {"blocks": pages["request"], "peers": b"\x01", "status": b"\x02"},
        "stream": {"bare": block[:-len(GR.proof(b))] + b"\x00\x00", "block": block + b"\x01" + GR.attachments((3, 0)),
                   "tx": b"\x01" + varint(5) + b"abcde"},
        "reply": {"rows": pages["reply"], "none": b"\x00"}, "keyed": {"value": pages["keyed"], "wide": varint(1 << 40) + bytes(range(32))},
    }


def claims(h, name, raw):
    """The smallest limit under which the bare decoder accepts the input."""
    low, high = 0, 1 << 20
    while low < high:
        middle = (low + high) // 2
        low, high = (low, middle) if h.bare(name, raw, middle)[0] == "ok" else (middle + 1, high)
    if h.bare(name, raw, low)[0] != "ok":
        raise ValueError('no limit up to %d accepts %s' % (1 << 20, name))
    return low


def cases():
    out = []
    h = Harness(X.load_image())
    b = BH.Build()
    bodies = ("direct", "outside", "entered")

    def add(name, what, context, raw, limit=UNBOUNDED, refuse=None):
        out.append(("%s:%s:%s" % (name, what, context), raw, limit, refuse))
    for name, values in samples(b).items():
        for label, raw in values.items():
            for context in CONTEXTS:
                add(name, "full", context, raw)
                add(name, "tail", context, raw + b"\x07tail")
                add(name, "short", context, raw[:-1])
            claimed = 100 if "--discover" in sys.argv else claims(h, name, raw)
            for at in range(min(len(raw), 40)):
                for context in bodies:
                    add(name, "marker", context, raw[:at] + b"\xfe" + raw[at + 1:])
            for n in sorted({*range(min(len(raw), 24)), *range(24, len(raw), 37)}):
                for context in bodies:
                    add(name, "cut", context, raw[:n])
            for n in sorted({*range(min(claimed, 24)), *range(24, claimed, 61), *range(max(claimed - 9, 0), claimed + 2)}):
                for context in bodies:
                    add(name, "limit", context, raw, n)
            for context in bodies:
                add(name, "variant", context, b"\x09" + raw)
                if len(raw) > 8 and name not in ("request", "keyed", "greeting") and label != "numbers":
                    for n in range(1, 60):
                        add(name, "refuse/" + label, context, raw, UNBOUNDED, n)
    if "--discover" in sys.argv:
        out = [j for i, j in enumerate(out) if ":full:" in j[0] or i % 40 == 0]
    return out


def run_job(img, plain, job, patches=None):
    kind, raw, limit, refuse = job
    name, _, context = kind.split(":")
    h = plain if refuse is None else Harness(img, patches, refuse)
    got, seen = h.entry(name, context, raw, limit)
    state, output, encoded, _, events = got
    if context in ("current", "gone"):
        if state != "noreturn" or events != ("panic",):
            raise X.Halt("%s returned" % kind)
    else:
        h.count, h.refuse = 0, refuse
        want = h.bare(name, raw, limit)
        once = CONTEXTS[context][0] and CONTEXTS[context][4] and state != "noreturn"
        calls = (*(("register",) if context == "first" else ()), *want[4], *(("once",) if once else ()))
        if got != (*want[:4], calls):
            raise X.Halt("%s: %s, decoder %s" % (kind, got, want))
    return state, "\t".join((
        kind, raw.hex() or "-", str(limit) if limit != UNBOUNDED else "-", "-" if refuse is None else str(refuse), state, output, seen,
        "-" if encoded is None else "=" if encoded == raw else encoded.hex(), GR.brief(";".join(events) or "-")))


if __name__ == "__main__":
    raise SystemExit(GR.start(sys.modules[__name__]))
