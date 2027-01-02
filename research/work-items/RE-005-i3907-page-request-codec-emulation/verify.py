#!/usr/bin/env python3
"""RE-005 #3907: the key-value page, the gossip request, the keyed number and the optional reply of #115, in both
directions of their codecs.

  rows     0x232c140 with 0x2cd7660, and 0x5825670 with 0x4e04cc0: vector of pairs of boxed byte slices
  page     0x5821940: rows, or an end marker, from a slice
  request  0x5aac6a0: three-way request
  keyed    0x5821720: u64 and 32 bytes, from a slice
  reply    0x4e05020: optional vector of signed block rows
  octet    0x4e04fc0, 0x5b56950, 0x232b1b0: one byte

Every value that a decoder returns goes through the encoder of the same type: 0x232baa0 (rows and page), 0x232bc10
(request), 0x58239f0 (keyed) and 0x5823bc0 (reply). Two more kinds of row take a decoded value: `room` runs the size
pass 0x232d8b0 or 0x2e374e0 with a counter that has only that many bytes left, and `grow` runs the write pass
0x2787e80 or 0x2e37360 into a vector of that capacity.

The harness and the driver (inputs in parallel, inverted branches, coverage) of
RE-005-i3907-gossip-response-decode-emulation are imported after checking their digest. The ELF is read as data after
its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-page-request-codec-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-page-request-codec-emulation/verify.py --write  # regenerate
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

GR_PATH = ROOT / "research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py"
GR_SHA256 = "5968f26b9da8a5d7b5868c09df2ef01417e88ec716f48f7611f7a138e0bfb957"
if hashlib.sha256(GR_PATH.read_bytes()).hexdigest() != GR_SHA256:
    raise SystemExit("gossip-response harness digest changed: %s" % GR_PATH)
_spec = importlib.util.spec_from_file_location("gossip_response_harness", GR_PATH)
GR = sys.modules["gossip_response_harness"] = importlib.util.module_from_spec(_spec)  # worker processes look it up by name
_spec.loader.exec_module(GR)
BS, BH, KM = GR.BS, GR.BH, GR.KM

# Entry of each decoder, with the element reader that its caller passes in RDX.
DECODERS = {
    "rows": ((0x232C140, 0x2CD7660), (0x5825670, 0x4E04CC0)), "page": ((0x5821940, None),), "request": ((0x5AAC6A0, None),),
    "keyed": ((0x5821720, None),), "reply": ((0x4E05020, None),),
    "octet": ((0x4E04FC0, None), (0x5B56950, None), (0x232B1B0, None)),
}
SLICE = ("page", "keyed")  # take (pointer, length, limit) and return the number of bytes used
ENCODERS = {"rows": 0x232BAA0, "page": 0x232BAA0, "request": 0x232BC10, "keyed": 0x58239F0, "reply": 0x5823BC0}
COUNT = {"rows": 0x232D8B0, "request": 0x2E374E0}
WRITE = {"rows": 0x2787E80, "request": 0x2E37360}
SCOPE = {
    0x232C140: "Vec of pairs, lower", 0x2CD7660: "pair, lower", 0x5825670: "Vec of pairs, upper", 0x4E04CC0: "pair, upper",
    0x5821940: "page from a slice", 0x5AAC6A0: "request", 0x5821720: "keyed number from a slice", 0x4E05020: "optional reply",
    0x4E04FC0: "u8", 0x5B56950: "u8", 0x232B1B0: "u8",
    0x232BAA0: "page, sized encoder", 0x232D8B0: "rows, size", 0x2787E80: "page, write", 0x2CD7FB0: "pair, write",
    0x232BC10: "request, sized encoder", 0x2E374E0: "request, size", 0x2E37360: "request, write",
    0x58239F0: "keyed number, sized encoder",
}
RELATIVE = {0x64E4FE0: 0x59624D0}
DISCOVERED = (0x29360E0, 0x2935E30, 0x59624D0, 0x5963650, 0x5824570, 0x5B57470, 0x5B571F0, 0x5B50990, 0x5B231B0)
M = (1 << 64) - 1
NICHE = 1 << 63
RES, OUT, REF, ENC = (X.HEAP_BASE + n for n in (0x400, 0x600, 0x700, 0x720))
VALUE = 8  # offset of the decoded value in every result
HEADER = GR.HEADER


class Harness(GR.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse)
        self.m.real |= frozenset((*SCOPE, *DISCOVERED))
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target

    def reset(self, raw):
        self.m.memory.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, None
        self.m.memory.put_bytes(RES, b"\x5a" * 0x60)
        if raw:
            self.m.memory.put_bytes(KM.INPUT, raw)

    def decode(self, op, copy, raw, limit):
        self.reset(raw)
        mem = self.m.memory
        entry, element = DECODERS[op][copy]
        flag, limit = (0, 0) if limit is None else (1, limit)
        used = read = "-"
        try:
            if op in SLICE:
                self.go(op, entry, {X.RDI: RES, X.RSI: KM.INPUT, X.RDX: len(raw), X.RCX: flag, X.R8: limit})
            else:
                mem.put_bytes(KM.DEC, struct.pack("<QQQQQ", flag, limit, KM.INPUT, len(raw), 0))
                args = {X.RDI: RES, X.RSI: KM.DEC}
                if element:
                    args[X.RDX] = element
                self.go(op, entry, args)
            if op in SLICE:
                failed, at = mem.read(RES, 8) == 1, RES + 8
                if not failed:
                    used = mem.read(RES + (0x20 if op == "page" else 0x30), 8)
            else:
                failed, at = mem.read(RES, 1) != KM.TAG_OK, RES
            state, output = ("err", self.error(at)) if failed else ("ok", self.shape(op))
            if failed and self.sizes:
                raise X.Halt("live allocations after an error: %s" % self.sizes)
        except KM.NoReturn as stop:
            state, output = "noreturn", str(stop)
        if op not in SLICE:
            _, _, ptr, left, read = struct.unpack("<QQQQQ", mem.bytes_at(KM.DEC, 40))
            used = len(raw) - left
            if ptr != KM.INPUT + used:
                raise X.Halt("cursor pointer and length disagree")
        return state, output, used, read, ";".join(self.events) or "-"

    def shape(self, op):
        a, _, c = struct.unpack("<3Q", self.m.memory.bytes_at(RES + VALUE, 24))
        if op == "octet":
            return "%d" % self.m.memory.read(RES + 1, 1)
        if op in ("rows", "page", "reply"):
            return "none" if a == NICHE else "%d/%d" % (c, a)
        return "value"

    def encode(self, op):
        """The encoder of this type on the decoded value: its bytes. The value itself must not change."""
        mem, before = self.m.memory, dict(self.sizes)
        held = {at: mem.bytes_at(at, n) for at, n in before.items() if n}
        value = mem.bytes_at(RES, 0x60)
        self.events, self.refuse = [], None
        if self.go(op, ENCODERS[op], {X.RDI: OUT, X.RSI: RES + VALUE, X.RDX: 0, X.RCX: 0}) != OUT:
            raise X.Halt("result pointer")
        tag, cap, ptr, n = struct.unpack("<4Q", mem.bytes_at(OUT, 32))
        if tag != 8 or n != cap or self.events != ["malloc(%d)" % cap] or self.sizes.pop(ptr) != cap:
            raise X.Halt("encoder result")
        self.same(before, held, value)
        return mem.bytes_at(ptr, n)

    def same(self, before, held, value):
        mem = self.m.memory
        if self.sizes != before or mem.bytes_at(RES, 0x60) != value or any(mem.bytes_at(at, len(b)) != b for at, b in held.items()):
            raise X.Halt("the encoder changed the value")

    def room(self, op, room):
        """The size pass on the decoded value with `room` bytes left in the counter: (state, bytes counted)."""
        mem = self.m.memory
        self.events = []
        mem.put_bytes(ENC, struct.pack("<3Q", 0, 0, M - room))
        mem.write(REF, 8, RES + VALUE)
        try:
            self.go(op, COUNT[op], {X.RDI: OUT, X.RSI: RES + VALUE if op == "rows" else REF, X.RDX: ENC})
            state = "ok" if mem.read(OUT, 8) == 8 else "error"
        except KM.NoReturn:
            if self.events != ["overflow"]:
                raise
            state = "overflow"
        return state, mem.read(ENC + 16, 8) - (M - room)

    def grow(self, op, room):
        """The write pass on the decoded value into a vector of capacity `room`: (bytes, final capacity, calls)."""
        mem, before = self.m.memory, dict(self.sizes)
        held = {at: mem.bytes_at(at, n) for at, n in before.items() if n}
        value = mem.bytes_at(RES, 0x60)
        ptr = self.alloc(room) if room else 1
        mem.put_bytes(ENC, struct.pack("<5Q", 0, 0, room, ptr, 0))
        mem.write(REF, 8, RES + VALUE)
        self.events = []
        self.go(op, WRITE[op], {X.RDI: OUT, X.RSI: REF, X.RDX: ENC})
        cap, ptr, n = struct.unpack("<3Q", mem.bytes_at(ENC + 16, 24))
        if mem.read(OUT, 8) != 8 or (self.sizes.pop(ptr, None) if cap else 0) != cap:
            raise X.Halt("written vector")
        self.same(before, held, value)
        return (mem.bytes_at(ptr, n) if n else b""), cap, ";".join(self.events) or "-"


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint
WIDTHS = GR.WIDTHS


def pairs(lengths, count=None):
    """Rows whose key and value have these lengths."""
    if count is not None and count != len(lengths):
        raise ValueError('pair count %r != rows %d' % (count, len(lengths)))
    return varint(len(lengths) if count is None else count) + b"".join(
        varint(k) + BS.payload(2 * i, k) + varint(v) + BS.payload(2 * i + 1, v) for i, (k, v) in enumerate(lengths))


def blob(b, n):
    return BS.signature(n & 1) + BH.head(n % 3, n, n) + varint(0) + b.qc(list(range(n))) + BS.payloads([n, 0])


def samples(b):
    few = pairs([(2, 0), (0, 3), (1, 1)])
    return {"rows": few, "page": b"\x00" + few, "request": b"\x00\xfb\x01\x01" + varint(1 << 40), "keyed": varint(70000) + bytes(range(32)),
            "reply": b"\x01\x02" + blob(b, 1) + blob(b, 2), "octet": b"\x07"}


def cases():
    out = []
    b = BH.Build()

    def add(kind, op, raw, limit=None, refuse=None):
        out.append(("%s:%s" % (op, kind), raw, limit, refuse))
    # 1. Rows and pages: counts, lengths at every varint width, empty keys and values.
    for lengths in ([], [(0, 0)], [(1, 0)], [(0, 1)], [(250, 251)], [(251, 250)], [(300, 7), (7, 300)], [(65535, 65536)],
                    [(65536, 0)], [(i % 5, i % 3) for i in range(250)], [(i % 3, i % 5) for i in range(251)], [(3, 9)] * 40):
        add("value", "rows", pairs(lengths))
        add("value", "page", b"\x00" + pairs(lengths) + b"tail")
    # Above 1 MiB of rows the vector starts smaller than the count and has to grow.
    add("value", "rows", pairs([(0, 0)] * 32769))
    for count in (3, 0x8001, 1 << 58, 1 << 59, (1 << 59) - 1, 1 << 63, M):
        for limit in (None, M):
            add("count", "rows", pairs([(1, 2), (2, 1)], count), limit)
            add("count", "page", b"\x00" + pairs([(1, 2), (2, 1)], count), limit)
    for n in (1 << 20, 1 << 63, M):
        for raw in (varint(n), varint(1) + b"k" + varint(n)):
            for limit in (None, 1 << 21, M):
                add("length", "rows", b"\x02" + raw, limit)
                add("length", "page", b"\x00\x02" + raw, limit)
    # 2. Variants, and every kind of wrong integer marker.
    for op in ("page", "request"):
        for raw in [bytes([n]) for n in (0, 1, 2, 3, 250, 251, 252, 253, 254, 255)] + [
                b"\xfb\x01\x00", b"\xfb\x02\x00", b"\xfb\x03\x00", b"\xfc\x00\x00\x00\x80", b"\xfd" + bytes(8), b"\xfe" + bytes(16), b"\xff" + bytes(16)]:
            add("variant", op, raw)
            add("variant", op, raw + bytes(20))
    for prefix, op in ((b"", "rows"), (b"\x01", "rows"), (b"\x01\x00", "rows"), (b"\x00", "page"), (b"\x00", "request"), (b"\x00\x05", "request"),
                       (b"", "keyed"), (b"", "reply"), (b"\x01", "reply")):
        for marker in (b"\xfe", b"\xff", b"\xfb", b"\xfc\x00", b"\xfd" + bytes(7)):
            add("marker", op, prefix + marker)
            add("marker", op, prefix + marker + bytes(16))
    # 3. The other values at every width.
    for i, word in enumerate(WIDTHS):
        add("value", "request", b"\x00" + varint(word) + varint(WIDTHS[-1 - i]))
        add("value", "keyed", varint(word) + bytes(range(i, i + 32)) + bytes(i))
    for n in (0, 1, 2, 127, 128, 255):
        add("value", "octet", bytes([n, 9]))
    for n in (0, 1, 2, 5):
        add("value", "reply", b"\x01" + varint(n) + b"".join(blob(b, i) for i in range(n)))
    for raw in (b"\x00", b"\x02", b"\xff", b"\x01\x01" + blob(b, 1)[:-1], b"\x01" + varint(1 << 60), b"\x01" + varint(M)):
        add("value", "reply", raw)
        add("value", "reply", raw, M)
    # 4. Size passes with little room, write passes into short vectors.
    for op, value in (("rows", pairs([])), ("rows", samples(b)["rows"]), ("rows", pairs([(251, 0), (5, 250)])), ("request", b"\x01"), ("request", b"\x02"),
                      ("request", samples(b)["request"]), ("request", b"\x00" + varint(250) + varint(1 << 63))):
        for n in range(len(value) + 2):
            add("room", op, value, n)
            add("grow", op, value, n)
    # 5. One small input per decoder, cut at every byte, under every limit, with every allocation refused.
    for op, raw in samples(b).items():
        for n in range(len(raw)):
            add("cut", op, raw[:n])
        for n in range(3000):
            add("limit/", op, raw, n)
        for n in range(1, 60) if op not in ("request", "keyed", "octet") else ():
            add("refuse/", op, raw, None, n)
    return out


def run_job(img, plain, job, patches=None):
    kind, raw, limit, refuse = job
    op, what = kind.split(":")
    lines = []
    for copy in range(len(DECODERS[op])):
        h = plain if refuse is None else Harness(img, patches, refuse)
        special = what in ("room", "grow")
        state, output, used, read, calls = h.decode(op, copy, raw, None if special else limit)
        encoded = None
        if special:
            if state != "ok":
                raise X.Halt("the value did not decode")
            if what == "room":
                state, output = h.room(op, limit)
                calls = "-"
            else:
                encoded, output, calls = h.grow(op, limit)
        elif state == "ok" and op in ENCODERS:
            encoded = h.encode(op)
        if op == "rows" and encoded is not None:
            if encoded[:1] != b"\x00":
                raise X.Halt("page tag")
            encoded = encoded[1:]
        lines.append("\t".join((
            kind, raw.hex() or "-", "-" if limit is None else str(limit), "-" if refuse is None else str(refuse), state, str(output),
            str(used), str(read), "-" if encoded is None else "=" if encoded == raw else encoded.hex() or ".", GR.brief(calls))))
    if len(set(lines)) != 1:
        raise X.Halt("copies differ:\n%s" % "\n".join(line[-600:] for line in lines))
    return state, lines[0]


if __name__ == "__main__":
    raise SystemExit(GR.start(sys.modules[__name__]))
