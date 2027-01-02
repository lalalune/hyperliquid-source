#!/usr/bin/env python3
"""RE-005 #3907: four sized encoders of #115, whole: 0x5823750 (forward frame), 0x58230c0 (twelve-way envelope),
0x5822f70 (gossip response) and 0x5822c50 (block with an optional commit proof).

  0x5823750  size pass 0x581ec90, malloc of exactly that size, write pass 0x581f160
  0x58230c0  size pass 0x542cfc0, malloc of exactly that size, write pass 0x542cc40
  0x5822f70  size pass 0x5aaac40, malloc of exactly that size, write pass 0x5aaa810
  0x5822c50  size and write passes inline; the optional commit proof through 0x4e05490 and 0x4e055d0

All are interpreted from the target's bytes on native values laid out by this script. Tag 4 of the envelope is the
state record (size 0x4e09dd0, write 0x4e09fe0) with its row, set, map and dated-map encoders; tag 2 is the attachment
rows. The timestamp encoders 0x4eca830, 0x4eca960 and 0x4ecaa90 also run on their own over a calendar grid.

vectors.tsv   one value and the bytes and capacity that the target returned
overflow.tsv  the size pass with a counter that has only `room` bytes left: where it panics and how much it had counted
              (for 0x5822c50 only its commit-proof part 0x4e05490, which takes the counter as an argument)
times.tsv     packed date, second, nanosecond; output of 0x4eca830; byte counts of 0x4eca960 and 0x4ecaa90
stops.tsv     inputs on which the target does not return (refused malloc, size above isize::MAX, overflow)

The layout builder of RE-005-i3907-wire-encoders-emulation-115 is imported after checking its digest. The ELF is read
as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-envelope-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-envelope-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

W_PATH = ROOT / "research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py"
W_SHA256 = "e1d0033c343ff54c7db56dd8b5657bf590b7d22ba1e4ea3dbab9c7886d2e57eb"
if hashlib.sha256(W_PATH.read_bytes()).hexdigest() != W_SHA256:
    raise SystemExit("wire-encoder harness digest changed: %s" % W_PATH)
_spec = importlib.util.spec_from_file_location("wire_encoder_harness", W_PATH)
W = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W)

FRAME, ENVELOPE, RESPONSE, BLOCK = 0x5823750, 0x58230C0, 0x5822F70, 0x5822C50
SIZE = {FRAME: 0x581EC90, ENVELOPE: 0x542CFC0, RESPONSE: 0x5AAAC40, BLOCK: 0x4E05490}
WRITE = {FRAME: 0x581F160, ENVELOPE: 0x542CC40, RESPONSE: 0x5AAA810}
SCOPE = {
    0x5823750: "forward frame, sized encoder", 0x581EC90: "forward frame, size", 0x58290F0: "pair body, size",
    0x5822C50: "block, sized encoder", 0x4E05490: "optional commit proof, size",
    0x5822F70: "gossip response, sized encoder", 0x5AAAC40: "gossip response, size", 0x5AAA810: "gossip response, write",
    0x5826F50: "peers, ring, size", 0x58272E0: "peers, ring, write", 0x52014F0: "peers, tree, size",
    0x5200490: "peers, tree, write", 0x5AAA630: "peer, write",
    0x5AA9710: "gossip status, size", 0x5AA9850: "gossip status, write",
    0x58230C0: "envelope, sized encoder", 0x542CFC0: "envelope, size", 0x542CC40: "envelope, write",
    0x4E09DD0: "state record, size", 0x4E09FE0: "state record, write",
    0x542C500: "word and address set, size", 0x542C880: "word and address set, write",
    0x5B56AC0: "vector of word, map and set, size", 0x5B56BF0: "vector of word, map and set, write",
    0x5201840: "dated map, tree, size", 0x5200B30: "dated map, tree, write",
    0x5828000: "dated map, ring, size", 0x5826990: "dated map, ring, write",
    0x4ECA960: "timestamp, size", 0x4ECA830: "timestamp, write", 0x4ECAA90: "timestamp, size through a pointer",
    0x542D5A0: "address set, write (tail)", 0x582BF00: "state record tail, write",
    0x4FB6130: "attachment rows, size", 0x4FB5FB0: "attachment rows, write",
}
SHARED = (0x5822160, 0x5822850)  # u32 and u64 counters behind 0x4ecaa90
DATED_TREE = (0x170, 0x1D0, 0x000, 0x168, 0x16A, 0x170, 0x008, 20, 0x0E4, 12)
PEER_TREE = (0x0E8, 0x148, 0x0B0, 0x0E4, 0x0E6, 0x0E8, 0x0B8, 4, 0x000, 16)
M64 = (1 << 64) - 1
NICHE = 1 << 63
IN, RET, ENC, ENV = (X.HEAP_BASE + n for n in (0x400, 0x100, 0x200, 0x300))
FILES = ("vectors.tsv", "overflow.tsv", "times.tsv", "stops.tsv")
HEADERS = ("case\tentry\tvalue\toutput", "case\troom\tstatus\tspent", "date\tsecond\tnano\toutput\tsize\tsize_ptr",
           "case\tentry\tsetup\treason\tdetail")


class Run(W.Builder):
    """One interpreter with the target's allocator and panics replaced by recorded doubles."""

    def __init__(self, img, patches=None, refuse=False):
        self.m = X.Machine(img, patches=patches)
        self.m.step_limit = 3_000_000
        poison = bytes([X.STACK_MARK])
        self.m.memory.fresh = (poison * X.STACK_SIZE, poison * X.HEAP_SIZE)
        self.m.memory.reset()
        super().__init__(self.m.memory, X.HEAP_BASE + 0x1000, X.STACK_MARK)
        self.img, self.refuse = img, refuse
        self.live, self.asked, self.next = {}, [], X.HEAP_BASE + X.HEAP_SIZE - 0x80000
        self.m.memory.statics.update(W.RELATIVE_SLOTS)
        self.m.memory.statics[W.IMPORT_MEMCPY_SLOT] = W.MARK_MEMCPY
        self.m.real = frozenset((*W.ALL_FDES, *SCOPE, *SHARED))
        r = W.RELATIVE_SLOTS
        self.m.slots = {
            r[0x64DF480]: self.malloc, r[0x64DF588]: self.realloc, r[0x64DF4A0]: self.free, W.MARK_MEMCPY: self.memcpy,
            r[0x64DF498]: lambda m: self.stop("handle_error", "%d,%d" % (m.regs[X.RDI], m.regs[X.RSI])),
            r[0x64DF520]: lambda m: self.stop("add_overflow", self.where(m)),
            r[0x64DF830]: lambda m: self.stop("unwrap", self.where(m)),
        }

    def where(self, m):
        return "%s:%d:%d" % tuple(self.img.location(m.regs[X.RDI], self.img.relative()))

    def stop(self, reason, detail):
        raise W.StopTrap((reason, detail))

    def malloc(self, m):
        self.allocate(m, m.regs[X.RDI])

    def allocate(self, m, n):
        self.asked.append(n)
        if self.refuse:
            m.regs[X.RAX] = 0
            return
        m.regs[X.RAX] = self.block(n)

    def block(self, n):
        at = self.next
        self.next = (at + n + 15) & ~15
        if self.next > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("allocation of %d" % n)
        self.live[at] = n
        return at

    def realloc(self, m):
        old, n = m.regs[X.RDI], m.regs[X.RSI]
        held = self.live.pop(old)
        self.allocate(m, n)
        m.memory.copy(m.regs[X.RAX], old, min(held, n))

    def free(self, m):
        if self.live.pop(m.regs[X.RDI], None) != m.regs[X.RSI]:
            raise X.Halt("free of an unknown block")

    def memcpy(self, m):
        if m.regs[X.RDX]:
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    # native values
    def vector(self, at, rows, stride, put):
        buf = self.alloc(len(rows) * stride) if rows else 8
        for i, row in enumerate(rows):
            put(buf + i * stride, row)
        for k, v in enumerate((len(rows), buf, len(rows))):
            self.mem.write(at + 8 * k, 8, v)

    def set(self, at, keys):
        self.write_btree(at, [(k, None) for k in keys], W.BTREE_SET_LAYOUT, tall(keys))

    def words(self, at, m):
        kind, rows = m
        if kind == "tree":
            self.mem.write(at, 8, NICHE)
            self.write_btree(at + 8, [(k, struct.pack("<Q", v)) for k, v in rows], W.BTREE_AU_LAYOUT, tall(rows))
        else:
            fill = bytes([self.poison]) * 4
            self.write_ring(at, [k + fill + struct.pack("<Q", v) for k, v in rows], 0x20, *kind)

    def dated(self, at, m):
        if m is None:
            self.mem.write(at, 8, NICHE + 1)
            return
        kind, rows = m
        rows = [(k, struct.pack("<3I", *t)) for k, t in rows]
        if kind == "tree":
            self.mem.write(at, 8, NICHE)
            self.write_btree(at + 8, rows, DATED_TREE, tall(rows))
        else:
            self.write_ring(at, [k + t for k, t in rows], 0x20, *kind)

    def record(self, at, r):
        def set_row(p, row):
            self.mem.write(p, 8, row[0])
            self.set(p + 8, row[1])

        def group(p, row):
            self.mem.write(p, 8, row[0])
            self.words(p + 8, row[1])
            self.set(p + 0x28, row[2])
        self.vector(at, r["rows"], 0x20, set_row)
        self.vector(at + 0x18, r["groups"], 0x40, group)
        self.dated(at + 0x30, r["dated"])
        for off, name in ((0x50, "first"), (0x68, "second"), (0x98, "keys")):
            self.set(at + off, r[name])
        self.mem.write(at + 0x80, 8, r["word"])
        self.mem.write(at + 0x88, 1, r["flag"])
        self.mem.write(at + 0x90, 8, r["number"])

    def block_row(self, at, row):
        def attachment(p, a):
            self.mem.put_bytes(p, a[0])
            self.mem.write(p + 0x20, 8, self.alloc_arc_vec_u8(a[1]))
        self.write_block_header(at, row["header"])
        self.write_sig_inline(at + 0x130, row["sig"])
        self.vector(at + 0x178, row["attachments"], 0x28, attachment)
        self.mem.put_bytes(at + 0x190, row["fixed"])

    def envelope(self, at, tag, v):
        w = self.mem.write
        w(at, 8, tag)
        if tag == 0:
            p = self.alloc(0x190)
            self.write_forward_frame(p, v)
            w(at + 8, 8, p)
        elif tag == 1:  # the payload is behind a pointer to the shared buffer
            p = self.alloc(8)
            w(p, 8, self.alloc_arc_vec_u8(b"" if isinstance(v, int) else v, v if isinstance(v, int) else None))
            w(at + 8, 8, p)
        elif tag in (2, 3):
            self.mem.put_bytes(at + 8, v[1])
            w(at + 0x28, 8, v[0])
            if tag == 2:
                buf = self.alloc(len(v[2]) * 0x1B0) if v[2] else 8
                for i, row in enumerate(v[2]):
                    self.block_row(buf + i * 0x1B0, row)
                w(at + 0x30, 8, buf)
                w(at + 0x38, 8, len(v[2]))
        elif tag == 4:
            p = self.alloc(0xB0)
            self.record(p, v)
            w(at + 8, 8, p)
        elif tag in (9, 10):
            p = self.alloc(32)
            self.mem.put_bytes(p, v[1])
            w(at + 8, 8, v[0])
            w(at + 0x10, 8, p)
        elif tag == 11:
            self.mem.put_bytes(at + 8, v)

    def response(self, at, tag, v):
        w = self.mem.write
        if tag == 0:  # rows of two shared pointers, or an error
            w(at, 8, 3)
            if isinstance(v, tuple):
                w(at + 8, 4, 1)
                for k, n in enumerate(v):
                    w(at + 0x10 + 8 * k, 8, n)
            else:
                w(at + 8, 4, 0)
                self.vector(at + 0x10, v, 0x10, self.write_client)
        elif tag == 1:
            w(at, 8, 4)
            kind, rows = v
            if kind == "tree":
                w(at + 8, 8, NICHE)
                pad = bytes([self.poison]) * 7
                self.write_btree(at + 0x10, [(k, struct.pack("<QB", n, f) + pad) for k, n, f in rows], PEER_TREE, tall(rows))
            else:
                pad = bytes([self.poison])
                self.write_ring(at + 8, [k + pad * 4 + struct.pack("<QB", n, f) + pad * 7 for k, n, f in rows], 0x18, *kind)
        elif v is None:
            w(at, 8, 2)
        else:
            w(at, 8, v[1] is not None)
            if v[1] is not None:
                w(at + 8, 8, v[1])
            for k, n in enumerate(v[0]):
                w(at + 0x10 + 8 * k, 8, n)

    def place(self, entry, value):
        if entry == FRAME:
            self.write_forward_frame(IN, value)
        elif entry == BLOCK:  # a pointer to the shared block, whose fields start 16 bytes in
            self.write_client(IN, {"block": value, "attachments": []})
        elif entry == RESPONSE:
            self.response(IN, *value)
        else:
            self.envelope(IN, *value)

    def encode(self, entry, value):
        self.place(entry, value)
        if self.m.run(entry, {X.RDI: RET, X.RSI: IN, X.RDX: 0, X.RCX: 0}) != RET:
            raise X.Halt("result pointer")
        tag, cap, ptr, n = (self.mem.read(RET + 8 * k, 8) for k in range(4))
        if tag != 8 or n != cap or self.asked != ([cap] if cap else []) or self.live != ({ptr: cap} if cap else {}):
            raise X.Halt("result %d, capacity %d, length %d, requests %s" % (tag, cap, n, self.asked))
        return self.mem.bytes_at(ptr, n)

    def grow(self, entry, value, cap):
        """The write pass alone, into a vector with room for `cap` bytes."""
        self.place(entry, value)
        self.mem.write(ENV, 8, IN)
        self.mem.put_bytes(ENC, struct.pack("<5Q", 0, 0, cap, self.block(cap) if cap else 1, 0))
        self.m.run(WRITE[entry], {X.RDI: RET, X.RSI: IN if entry == FRAME else ENV, X.RDX: ENC})
        cap, ptr, n = (self.mem.read(ENC + 16 + 8 * k, 8) for k in range(3))
        if self.mem.read(RET, 8) != 8 or self.live != {ptr: cap}:
            raise X.Halt("grown vector: capacity %d, live %s" % (cap, self.live))
        return self.mem.bytes_at(ptr, n)

    def size(self, entry, value, room):
        """The size pass alone, with `room` bytes left in the counter."""
        self.place(entry, value)
        self.mem.write(ENV, 8, IN)
        at = {FRAME: IN, ENVELOPE: ENV, RESPONSE: ENV, BLOCK: self.mem.read(IN, 8) + 0x188}[entry]
        self.mem.put_bytes(ENC, struct.pack("<3Q", 0, 0, M64 - room))
        try:
            self.m.run(SIZE[entry], {X.RDI: RET, X.RSI: at, X.RDX: ENC})
            status = "ok" if self.mem.read(RET, 8) == 8 else "error"
        except W.StopTrap as trap:
            if trap.payload != ("add_overflow", "z_forks/bincode-fork/src/enc/write.rs:78:9"):
                raise
            status = "overflow"
        return status, self.mem.read(ENC + 16, 8) - (M64 - room)

    def time(self, t):
        """0x4eca830 into an empty vector, 0x4eca960 with an inline counter, 0x4ecaa90 through a pointer."""
        self.mem.put_bytes(IN, struct.pack("<3I", *t))
        self.mem.put_bytes(ENC, struct.pack("<5Q", 0, 0, 0, 1, 0))
        self.m.run(0x4ECA830, {X.RDI: RET, X.RSI: IN, X.RDX: ENC})
        ok = [self.mem.read(RET, 8)]
        out = self.mem.bytes_at(self.mem.read(ENC + 0x18, 8), self.mem.read(ENC + 0x20, 8))
        self.mem.write(ENC + 0x10, 8, 0)
        self.m.run(0x4ECA960, {X.RDI: RET, X.RSI: IN, X.RDX: ENC})
        ok.append(self.mem.read(RET, 8))
        inline = self.mem.read(ENC + 0x10, 8)
        self.mem.write(ENV, 8, 0)
        self.mem.write(ENC + 0x10, 8, ENV)
        self.m.run(0x4ECAA90, {X.RDI: RET, X.RSI: IN, X.RDX: ENC})
        ok.append(self.mem.read(RET, 8))
        if ok != [8, 8, 8]:
            raise X.Halt("timestamp results %s" % ok)
        return "%d\t%d\t%d\t%s\t%d\t%d" % (*t, out.hex(), inline, self.mem.read(ENV, 8))


def tall(rows):
    return 1 if len(rows) >= 3 and len(rows) != 11 else 0


# the same values as text: numbers in decimal, bytes in hex, "." for no bytes, counts before rows
def hx(b):
    return bytes(b).hex() or "."


def t_sig(s):
    return [*s["limbs"], s["recovery"]]


def t_quorum(q):
    out = [*q["fields"], q["hash"], len(q["votes"])]
    for v in q["votes"]:
        out += [v["signer"], *t_sig(v["sig"])]
    return out


def t_timeout(t):
    out = [t["field"], *t_quorum(t["quorum"]), len(t["votes"])]
    for v in t["votes"]:
        out += [v["signer"], v["value"], *t_sig(v["sig"])]
    return out


def t_header(h):
    p = h["parent"]
    out = [h["address"], len(h["hashes"]), *h["hashes"], h["packed_date"], h["second_of_day"], h["nanoseconds"]]
    if p["variant"] == "Quorum":
        return out + [0, *t_quorum(p["quorum"])]
    extra = p["extra"]
    return out + [1, *t_timeout(p["certificate"]), *([0] if extra is None else [1, *t_quorum(extra)])]


def t_list(rows, row=lambda k: [hx(k)]):
    return [len(rows), *(x for r in rows for x in row(r))]


def t_status(s):
    out = [s["sender"], s["word_78"], s["word_a4"], s["signed_80"], s["word_88"]]
    snap = s["snapshot"]
    if snap is None:
        return out + [0]

    def pairs(rows):
        return t_list(rows, lambda r: [r["addr"], r["value"]])

    def keys(ks):
        return t_list(ks, lambda k: [k])
    m, a = snap["map_and_set"], snap["addresses"]
    out += [1, *([0] if m is None else [1, *pairs(m["rows"]), *keys(m["keys"])])]
    return out + [*([0] if a is None else [1, *keys(a["keys"])]), *pairs(snap["values"]["rows"])]


def t_frame(f):
    b = f["body"]
    v = b["variant"]
    order = ("Opaque", "Timeout", "Header", "Vote", "TimeoutVote", "Status", "Pair")
    out = [f["origin"], order.index(v)]
    if v == "Opaque":
        return out + [b["bytes_hex"] or "."]
    if v == "Timeout":
        return out + t_timeout(b["timeout"])
    out += t_sig(b["sig"])
    if v == "Header":
        return out + t_header(b["header"])
    if v == "Vote":
        return out + [b["sender"], *b["words"], b["hash"]]
    if v == "TimeoutVote":
        return out + [b["sender"], *b["words"], *t_quorum(b["quorum"])]
    if v == "Status":
        return out + t_status(b["status"])
    return out + [b["a"], b["b"], b["x"], b["y"]]


def t_record(r):
    def pair(kv):
        return [hx(kv[0]), kv[1]]
    out = [r["number"], *t_list(r["rows"], lambda x: [x[0], *t_list(x[1])])]
    out += t_list(r["groups"], lambda g: [g[0], *t_list(g[1][1], pair), *t_list(g[2])])
    out += t_list(r["keys"])
    if r["dated"] is None:
        out += [0]
    else:
        out += [2 if r["dated"][0] == "tree" else 1, *t_list(r["dated"][1], lambda kv: [hx(kv[0]), *kv[1]])]
    return out + [*t_list(r["first"]), *t_list(r["second"]), r["word"], r["flag"]]


def t_proof(p):
    return [0] if p is None else [1, *t_sig(p["signature"]), *t_header(p["header"]), *t_quorum(p["quorum"])]


def t_block(b):
    return [*t_sig(b["signature"]), *t_header(b["header"]), *t_proof(b["commit_proof"])]


def tokens(entry, value):
    if entry == FRAME:
        return t_frame(value)
    if entry == BLOCK:
        return t_block(value)
    if entry == RESPONSE:
        tag, v = value
        if tag == 0 and isinstance(v, tuple):
            return [0, 1, *v]
        if tag == 0:
            return [0, 0, *t_list(v, lambda c: [*t_block(c["block"]), *t_list(c["attachments"], lambda a: [
                a["id"], a["bytes_hex"] or "."])])]
        if tag == 1:
            return [1, int(v[0] == "tree"), *t_list(v[1], lambda p: [hx(p[0]), p[1], int(p[2])])]
        return [2, 0] if v is None else [2, 1, *v[0], *([0] if v[1] is None else [1, v[1]])]
    tag, v = value
    if tag == 0:
        rest = t_frame(v)
    elif tag in (1, 11):
        rest = [hx(v)]
    elif tag == 2:
        rest = [v[0], hx(v[1]), *t_list(v[2], lambda r: [
            hx(r["fixed"]), *t_sig(r["sig"]), *t_header(r["header"]),
            *t_list(r["attachments"], lambda a: [hx(a[0]), hx(a[1])])])]
    elif tag == 4:
        rest = t_record(v)
    elif tag in (3, 9, 10):
        rest = [v[0], hx(v[1])]
    else:
        rest = []
    return [tag, *rest]


# cases
NUMBERS = (0, 1, 250, 251, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, 1 << 63, M64)


def octets(seed, n):
    return bytes((seed * 37 + i * 11 + 1) & 0xFF for i in range(n))


def keyset(seed, n):
    if not 0 <= seed <= 0xFF or not 0 <= n <= 256:
        raise ValueError("keyset seed/count out of range: %r %r" % (seed, n))
    return [bytes([seed, i]) + octets(seed + i, 18) for i in range(n)]


def date(y, ordinal):
    """chrono's packed NaiveDate: year, ordinal and the year flags, taken from the harness's own packing."""
    base = W.packed_date_from_ymd(y, 1, 1)
    return (base & ~(511 << 4) | ordinal << 4) & 0xFFFFFFFF


YEARS = (-262143, -401, -400, -399, -101, -100, -99, -5, -4, -1, 0, 1, 3, 4, 99, 100, 101, 400, 401, 1600, 1899, 1900,
         1969, 1970, 1971, 1972, 2000, 2024, 2026, 2100, 9999, 262142)


def times():
    for y in YEARS:
        leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
        for ordinal in (1, 60, 366 if leap else 365):
            for second in (0, 1, 125, 126, 86399):
                for nano in ((0, 999_999_999) if second else (250, 251, 0xFFFF, 0x10000, 1_999_999_999)):
                    yield date(y, ordinal), second, nano


def ring(rng, n):
    if n == 0 and rng.random() < 0.5:
        return 0, 0
    cap = n + rng.randrange(3) + (n == 0)
    return cap, cap - 1 if rng.random() < 0.6 else rng.randrange(cap)  # mostly wrapped around the end


def record(rng, shape):
    def number():
        return rng.choice(NUMBERS)

    def count(top=6):
        return rng.choice((0, 1, 2, 3, 5, 11, 12)[:top]) if shape != "empty" else 0

    def keys():
        return keyset(rng.randrange(256), count(7))

    def words():
        rows = [(k, number()) for k in keys()]
        return ("tree" if rng.random() < 0.5 else ring(rng, len(rows))), rows

    def when():
        return date(rng.choice(YEARS), rng.randrange(1, 366)), rng.randrange(86400), rng.choice((0, 250, 251, 65536, 999_999_999))
    kind = shape if shape in ("none", "ring", "tree") else rng.choice(("none", "ring", "tree"))
    if kind == "none":
        dated = None
    else:
        rows = [(k, when()) for k in keys()]
        dated = ("tree" if kind == "tree" else ring(rng, len(rows))), rows
    return {
        "number": number(), "rows": [(number(), keys()) for _ in range(count(4))],
        "groups": [(number(), words(), keys()) for _ in range(count(4))], "keys": keys(), "dated": dated,
        "first": keys(), "second": keys(), "word": number(), "flag": rng.choice((0, 1)),
    }


def cases():
    rng = random.Random(3907)
    frames = [c for c in W.build_cases() if c["kind"] == "forward"]
    for snap in ("all_none_ring_empty", "ring_wrapped_and_btree_h0", "btree_empty"):
        for signed in (0, -1, 125, -126, 1 << 31):
            frames.append({"origin": W.addr(5), "body": {"variant": "Status", "sig": W.sig(3),
                                                         "status": W.make_status(rng.randrange(5), signed, snap)}})
    for k, n in enumerate(NUMBERS):
        frames.append({"origin": W.addr(k), "body": {"variant": "Pair", "sig": W.sig(k), "a": W.addr(9), "b": W.addr(8),
                                                     "x": n & 0xFFFFFFFF, "y": n}})
        frames.append({"origin": W.addr(k), "body": {"variant": "Timeout", "timeout":
                                                     W.make_timeout(k, k % 4, k % 5, "ring", "ring" if k % 2 else "btree")}})
        frames.append({"origin": W.addr(k), "body": {"variant": "Opaque", "bytes_hex": octets(k, (0, 1, 250, 251, 300)[k % 5]).hex()}})
    out = [(FRAME, f) for f in frames]
    out += [(ENVELOPE, (0, f)) for f in frames[::3]]
    out += [(ENVELOPE, (1, octets(n, n))) for n in (0, 1, 31, 250, 251, 300)]
    out += [(ENVELOPE, (tag, (n, octets(tag + k, 32)))) for tag in (3, 9, 10) for k, n in enumerate(NUMBERS)]
    out += [(ENVELOPE, (tag, None)) for tag in (5, 6, 7, 8)]
    out += [(ENVELOPE, (11, struct.pack("<Q", b))) for b in (0, 1, 1 << 63, 0x7FF0000000000001, 0xFFF8000000000000, M64)]
    headers = [c["body"]["header"] for c in frames if c["body"]["variant"] == "Header"]
    quorum = {"variant": "Quorum", "quorum": W.make_quorum(4, 0)}
    headers += [W.make_header(k, k % 3, 2020 + k, 1 + k, 3, k, k * 99, quorum) for k in range(4)]
    for k, n in enumerate(NUMBERS):
        rows = [{"fixed": octets(k + i, 32), "sig": W.sig(k + i), "header": headers[(k + i) % len(headers)],
                 "attachments": [(octets(k + j, 32), octets(j, (0, 5, 251)[(k + j) % 3])) for j in range((i + k) % 4)]}
                for i in range(k % 4)]
        out.append((ENVELOPE, (2, (n, octets(k, 32), rows))))
    blocks = []
    for k in range(16):
        proof = {"signature": W.sig(k + 1), "header": headers[(k * 5 + 1) % len(headers)], "quorum": W.make_quorum(k, k % 4)}
        blocks.append({"signature": W.sig(k), "header": headers[k % len(headers)], "commit_proof": proof if k % 3 else None})
    out += [(BLOCK, b) for b in blocks]
    for n in range(4):
        out.append((RESPONSE, (0, [{"block": blocks[(3 * n + i) % 16], "attachments": [
            {"id": octets(j, 32).hex(), "bytes_hex": octets(j, 7 * j).hex()} for j in range((n + i) % 3)]} for i in range(n)])))
    out += [(RESPONSE, (0, (tag,))) for tag in (0, 2, 3, 4)]
    out += [(RESPONSE, (0, (tag, n, NUMBERS[-1 - k]))) for tag in (1, 5, 6) for k, n in enumerate(NUMBERS)]
    for k in range(24):
        rows = [(bytes([k, i, 255 - k, i ^ k]), rng.choice(NUMBERS), rng.random() < 0.5) for i in range((0, 1, 2, 3, 5, 11, 12)[k % 7])]
        out.append((RESPONSE, (1, ("tree" if k % 2 else ring(rng, len(rows)), rows))))
    out += [(RESPONSE, (2, None))]
    for k, n in enumerate(NUMBERS):
        fields = [NUMBERS[(k + j) % len(NUMBERS)] for j in range(4)]
        out += [(RESPONSE, (2, (fields, None))), (RESPONSE, (2, (fields, n)))]
    for k in range(120):
        out.append((ENVELOPE, (4, record(rng, ("empty", "none", "ring", "tree", "any")[k % 5]))))
    return out


def swept(jobs):
    """Rows for overflow.tsv: short ones of each tag, and a few records with rows in every container."""
    seen, picked = {}, []
    for i, (entry, value) in enumerate(jobs):
        kind = {FRAME: lambda: value["body"]["variant"], ENVELOPE: lambda: value[0],
                RESPONSE: lambda: (value[0], value[0] == 1 and value[1][0] == "tree", isinstance(value[1], tuple)),
                BLOCK: lambda: value["commit_proof"] is None}[entry]()
        key = (entry, kind, value[1]["dated"] and value[1]["dated"][0] == "tree" if (entry, kind) == (ENVELOPE, 4) else 0)
        n = sum(len(str(t)) // 2 if isinstance(t, str) else 3 for t in tokens(entry, value))
        if n <= 1100 and seen.get(key, 0) < 3 and (kind != 4 or n > 300):
            seen[key] = seen.get(key, 0) + 1
            picked.append(i)
    return picked


def stops(img):
    """Inputs on which the target does not return."""
    out = []
    for name, entry, value, refuse in (
        ("refuse", FRAME, {"origin": W.addr(1), "body": {"variant": "Opaque", "bytes_hex": "01"}}, True),
        ("refuse", ENVELOPE, (11, bytes(8)), True),
        ("refuse", RESPONSE, (2, None), True),
        ("refuse", BLOCK, {"signature": W.sig(1), "header": W.make_header(
            1, 0, 2020, 1, 1, 0, 0, {"variant": "Quorum", "quorum": W.make_quorum(1, 0)}), "commit_proof": None}, True),
        ("payload length 2^63-10", ENVELOPE, (1, (1 << 63) - 10), True),
        ("payload length 2^63-9", ENVELOPE, (1, (1 << 63) - 9), False),
        ("payload length 2^64-10", ENVELOPE, (1, M64 - 9), False),
        ("payload length 2^64-9", ENVELOPE, (1, M64 - 8), False),
    ):
        r = Run(img, refuse=refuse)
        try:
            r.encode(entry, value)
            raise X.EvidenceError("%s returned" % name)
        except W.StopTrap as trap:
            out.append((r, "%d\t%#x\t%s\t%s\t%s" % (len(out), entry, name, *trap.payload)))
    return out


# target mutants: every conditional branch that ran in SCOPE, inverted
def branches(img, extents, seen):
    out = []
    for start in SCOPE:
        for row in X.decode_range(img, start, extents[start]):
            if row.va not in seen:
                continue
            code = img.blob[img.offset(row.va):img.offset(row.va) + 2]
            if 0x70 <= code[0] < 0x80:
                out.append((start, row.va, code[0]))
            elif code[0] == 0x0F and 0x80 <= code[1] < 0x90:
                out.append((start, row.va + 1, code[1]))
    return out


def job_line(img, i, entry, value, patches=None):
    r = Run(img, patches)
    out = r.encode(entry, value)
    return r, "%d\t%#x\t%s\t%s" % (i, entry, " ".join(map(str, tokens(entry, value))), out.hex())


def generate(img):
    seen, rows, sweep, dates = set(), [], [], []
    jobs = cases()
    for i, (entry, value) in enumerate(jobs):
        r, line = job_line(img, i, entry, value)
        seen |= r.m.seen
        rows.append(line)
    grown = 0
    for i, (entry, value) in enumerate(jobs):
        want = bytes.fromhex(rows[i].rsplit("\t", 1)[1])
        for cap in sorted({0, len(want) // 2, len(want) - 1}) if entry in WRITE else ():
            r = Run(img)
            if r.grow(entry, value, cap) != want:
                raise X.EvidenceError("case %d written with capacity %d differs" % (i, cap))
            seen |= r.m.seen
            grown += 1
    for i in swept(jobs):
        full = Run(img).size(*jobs[i], M64)[1]
        if jobs[i][0] != BLOCK and full != len(rows[i].rsplit("\t", 1)[1]) // 2:
            raise X.EvidenceError("case %d: counted %d" % (i, full))
        for room in range(full + 2):
            r = Run(img)
            status, spent = r.size(*jobs[i], room)
            seen |= r.m.seen
            if (status == "ok") != (room >= full) or (status == "ok" and spent != full):
                raise X.EvidenceError("case %d with room %d: %s after %d" % (i, room, status, spent))
            if sweep and sweep[-1][0] == i and sweep[-1][3:] == [status, spent]:
                sweep[-1][2] = room
            else:
                sweep.append([i, room, room, status, spent])
    for t in times():
        r = Run(img)
        dates.append(r.time(t))
        seen |= r.m.seen
    ends = stops(img)
    for r, _ in ends:
        seen |= r.m.seen
    texts = [rows, ["%d\t%d..%d\t%s\t%d" % tuple(s) for s in sweep], dates, [line for _, line in ends]]
    return ["\n".join([h, *t]) + "\n" for h, t in zip(HEADERS, texts)], seen, sum(s[2] - s[1] + 1 for s in sweep), grown


def run_mutant(args):
    start, va, byte, picked, rows, dates = args
    img = X.load_image()
    patches = {va: byte ^ 1}
    jobs = cases()
    failures = (W.StopTrap, X.Halt, X.EvidenceError, KeyError, IndexError, ValueError, OverflowError, struct.error)
    if start in (0x4ECA830, 0x4ECA960, 0x4ECAA90):
        for t, want in zip(list(times())[::7], dates[::7]):
            try:
                if Run(img, patches).time(t) != want:
                    return "time"
            except failures:
                return "time"
    for i in picked:
        try:
            if job_line(img, i, *jobs[i], patches)[1] != rows[i]:
                return "row %d" % i
            if jobs[i][0] in WRITE and Run(img, patches).grow(*jobs[i], 0).hex() != rows[i].rsplit("\t", 1)[1]:
                return "growth of row %d" % i
        except failures:
            return "row %d" % i
    try:
        if "\n".join([HEADERS[3], *(line for _, line in stops_with(img, patches))]) + "\n" != (HERE / "stops.tsv").read_text():
            return "stop"
    except failures:
        return "stop"
    return None


def stops_with(img, patches):
    global Run
    plain = Run

    class Patched(plain):
        def __init__(self, img, _=None, refuse=False):
            plain.__init__(self, img, patches, refuse)
    Run = Patched
    try:
        return stops(img)
    finally:
        Run = plain


def main():
    from multiprocessing import Pool
    img = X.load_image()
    rel = img.relative()
    for slot, target in W.RELATIVE_SLOTS.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x" % slot)
    extents = {start: img.exact_fde(start)[1] for start in SCOPE}
    texts, seen, runs, grown = generate(img)
    write = "--write" in sys.argv
    if write:
        for name, text in zip(FILES, texts):
            (HERE / name).write_text(text)
    bad = [name for name, text in zip(FILES, texts) if (HERE / name).read_text() != text]
    if bad:
        print("MISMATCH:", *bad, file=sys.stderr)
        return 1
    coverage = {}
    for start, role in SCOPE.items():
        vas = [r.va for r in X.decode_range(img, start, extents[start])]
        missed = ["%#x" % va for va in vas if va not in seen]
        coverage["%#x" % start] = {"role": role, "end": "%#x" % extents[start], "instructions": len(vas),
                                   "interpreted": len(vas) - len(missed), "not_run": missed}
    rows, dates = texts[0].splitlines()[1:], texts[2].splitlines()[1:]
    order = sorted(range(len(rows)), key=lambda i: len(rows[i]))
    groups = {}
    for i in order:
        _, entry, value, _ = rows[i].split("\t")
        words = value.split(" ")
        kind = words[1] if entry == hex(FRAME) else words[0] if entry == hex(ENVELOPE) else " ".join(words[:2])
        groups.setdefault((entry, kind if entry != hex(BLOCK) else ""), []).append(i)
    picked = [i for g in groups.values() for i in g[len(g) // 3::max(1, len(g) // 12)]]
    muts = branches(img, extents, seen)
    with Pool(4) as pool:
        found = pool.map(run_mutant, [(*m, picked, rows, dates) for m in muts], chunksize=1)
    survivors = ["%#x" % va for (_, va, _), hit in zip(muts, found) if hit is None]
    summary = {
        "target_sha256": X.SHA256, "rows": len(rows), "overflow_runs": runs, "growing_writes": grown, "times": len(dates),
        "sha256": {n: hashlib.sha256(t.encode()).hexdigest() for n, t in zip(FILES, texts)},
        "coverage": coverage, "inverted_branches": len(muts), "undetected": survivors,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "verification.json").write_text(blob)
        print("WROTE")
    elif (HERE / "verification.json").read_text() != blob:
        print("MISMATCH: verification.json", file=sys.stderr)
        return 1
    done = sum(c["interpreted"] for c in coverage.values()), sum(c["instructions"] for c in coverage.values())
    print("OK: %d rows, %d writes into short vectors, %d counter runs, %d timestamps, %d stops; %d of %d instructions in %d functions; "
          "%d of %d inverted branches detected" % (len(rows), grown, runs, len(dates), len(texts[3].splitlines()) - 1, *done,
                                                    len(SCOPE), len(muts) - len(survivors), len(muts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
