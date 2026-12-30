#!/usr/bin/env python3
"""RE-005 #3907: the two #115 block-header decoders run end to end from wire bytes.

  lower  0x2cdc130..0x2cdc7d1   (called by 0x282daa0)
  upper  0x59d5ea0..0x59d6516   (called by 0x5b56660)

Each reads a 20-byte address, a vector of 32-byte hashes, a timestamp (0x26e2c30 / 0x4ece880: i64 seconds, u32
nanoseconds, chrono's calendar constructor 0x1628f50), then a parent: a QC (0x2e3c2e0 / 0x5968d20) or a timeout
certificate (0x2e3c6c0 / 0x5968f10) followed by an optional QC (0x232b370 / 0x4e05180). All of that runs here as
target code, including the vote vectors, both sorts, the deduplication, the ring and B-tree builders and the drop
glue of the parts already built when a later field fails. Recorded doubles: the allocator, memcpy/memmove/memcmp,
the two allocation-error handlers, the core panic entries, and alloc's formatting of the "invalid time" message
(its template bytes, argument values and Display functions are checked, the text is then produced here).

The harness of RE-005-i3907-keyed-map-decode-emulation (allocator and mem doubles, GOT bindings) is imported after
checking its digest. The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-block-header-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-block-header-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

KM_PATH = ROOT / "research/work-items/RE-005-i3907-keyed-map-decode-emulation/verify.py"
KM_SHA256 = "110477053a191070931f4de53554a05ee46636c2064dfea0ca0d6f0dd376f170"
if hashlib.sha256(KM_PATH.read_bytes()).hexdigest() != KM_SHA256:
    raise SystemExit("keyed-map harness digest changed: %s" % KM_PATH)
_spec = importlib.util.spec_from_file_location("keyed_map_harness", KM_PATH)
KM = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KM)

OUT = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"
COPIES = {"lower": 0x2CDC130, "upper": 0x59D5EA0}
# Codec functions of each copy; every one must be an FDE start and must run.
CODECS = {
    "lower": {
        0x2CDC130: "block header", 0x232C3C0: "Vec<[u8; 32]>", 0x2E4C0D0: "[u8; 32] element",
        0x2CD7CA0: "[u8; 32]", 0x26E2C30: "timestamp", 0x2935AE0: "i64 varint", 0x2CD79C0: "u32 varint",
        0x2CD7AC0: "u64 varint", 0x2E3C2E0: "QC", 0x232D270: "Vec of QC votes", 0x29357B0: "QC vote",
        0x2E3C6C0: "timeout certificate", 0x232C8A0: "Vec of timeout votes", 0x2935960: "timeout vote",
        0x232B370: "Option<QC>", 0x2CD7D20: "[u8; 20]", 0x2CD7830: "signature", 0x2CD7D90: "[u64; 4]",
    },
    "upper": {
        0x59D5EA0: "block header", 0x5824340: "Vec<[u8; 32]>", 0x4E182E0: "[u8; 32] element",
        0x5821430: "[u8; 32]", 0x4ECE880: "timestamp", 0x5659E00: "i64 varint", 0x5821150: "u32 varint",
        0x5821250: "u64 varint", 0x5968D20: "QC", 0x4DE6470: "vote map", 0x5825E60: "Vec of QC votes",
        0x5820E50: "QC vote", 0x542EFE0: "QC vote tail", 0x5820C70: "timeout vote", 0x542C290: "timeout vote tail",
        0x5968F10: "timeout certificate", 0x58258F0: "Vec of timeout votes",
        0x4E05180: "Option<QC>", 0x581FEC0: "[u8; 20]", 0x5821540: "[u64; 4]",
    },
}
SHARED = {0x58225C0: "slow u64 varint", 0x5822490: "slow u32 varint", 0x5822700: "invalid integer",
          0x1628F50: "NaiveDate::from_num_days_from_ce_opt"}
# GOT slots (R_X86_64_RELATIVE) beyond the keyed-map packet's; checked against .rela.dyn.
RELATIVE = {
    0x64DFFF0: 0x1628F50, 0x64E7F70: 0x5822490,  # calendar constructor, slow u32 reader
    0x64DF6E8: 0x141E3A0, 0x64E0BC8: 0x1689590, 0x64E0270: 0x1688A20,  # alloc's format, Display of i64 and u32
    0x64E88D8: 0x4F39140, 0x64E88E0: 0x4F3ADA0,  # long sorts of the QC and timeout votes
    0x64E51B0: 0x4F3AB90, 0x64E5330: 0x4F42F20,  # long sorts inside the two tree collectors
    0x64EB988: 0x4EC1A80, 0x64EB3A8: 0x4E71D90,  # their partition helpers
}
# Library-shaped helpers the rows reach (found with --discover; listed so that the check is closed).
DISCOVERED = (
    # lower: sort, dedup, ring shrink, drops; long-sort helpers; tree collectors with bulk push
    0x26CA5E0, 0x2319AD0, 0x24D9A40, 0x2C98B20, 0x4F39140, 0x4FAB020, 0x4F3ADA0, 0x4FA2C00, 0x4EC1A80, 0x4E71D90,
    0x541BA50, 0x239FC90, 0x4F3AB90, 0x4F57800, 0x23A49E0, 0x22C7C30, 0x4F42F20, 0x4F8C880, 0x1D1A460, 0x4E68420,
    0x2448AA0,
    # upper, same roles
    0x5B2D7C0, 0x5801CA0, 0x53E6AA0, 0x4DBF950, 0x53EA3D0, 0x5B2E330, 0x5808D90, 0x59532F0, 0x515D480, 0x5AD68F0,
    0x4CC7770, 0x5164930, 0x5AD35A0, 0x4CDF3E0, 0x51DDA90,
)
FORMAT = 0x141E3A0   # alloc::fmt::format
TEMPLATE = 0x448063  # "invalid time secs={} nsecs={}"
DISPLAY = {0x1689590: "i64", 0x1688A20: "u32"}
OPTION_NAMES = (0x5EB1F5, 0x917451)
PARENT_NAMES = (0x60F7F5, 0x938666)
RANGE01 = 0x451270
NICHE = 1 << 63
QC_TAG = NICHE + 1
SEEN = set()
M = (1 << 64) - 1
QC_NODES = KM.MAPS["sig_map"]
RES = X.HEAP_BASE + 0x400
RES_SIZE = 0x130


class Harness(KM.Harness):
    def __init__(self, img, patches=None, refuse=None, real=()):
        super().__init__(img, patches, refuse)
        self.img = img
        self.m.real = frozenset(KM.REAL) | frozenset(CODECS["lower"]) | frozenset(CODECS["upper"]) | frozenset(
            SHARED) | frozenset(DISCOVERED) | frozenset(real)
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        self.m.slots[FORMAT] = self.format

    def format(self, m):
        """alloc::fmt::format of the time error: check the template and both arguments, return the String."""
        mem = m.memory
        out, template, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if template != TEMPLATE:
            raise X.Halt("format template %#x" % template)
        a, fa, b, fb = struct.unpack("<4Q", mem.bytes_at(args, 32))
        if DISPLAY.get(fa) != "i64" or DISPLAY.get(fb) != "u32":
            raise X.Halt("format arguments %#x %#x" % (fa, fb))
        text = b"invalid time secs=%d nsecs=%d" % (
            struct.unpack("<q", mem.bytes_at(a, 8))[0], struct.unpack("<I", mem.bytes_at(b, 4))[0])
        self.events.append("format")
        ptr = self.alloc(len(text))
        mem.put_bytes(ptr, text)
        mem.put_bytes(out, struct.pack("<QQQ", len(text), ptr, len(text)))

    def run_header(self, copy, raw, limit, rows):
        m = self.m
        m.memory.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, rows
        m.memory.put_bytes(RES, b"\x5a" * RES_SIZE)
        if raw:
            m.memory.put_bytes(KM.INPUT, raw)
        m.memory.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, KM.INPUT, len(raw), 0))
        try:
            try:
                m.run(COPIES[copy], {X.RDI: RES, X.RSI: KM.DEC})
            except X.Halt as exc:
                exc.regs = list(m.regs)
                raise
            finally:
                SEEN.update(m.seen)
            status, output = self.describe()
        except KM.NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(KM.DEC, 40))
        consumed = len(raw) - left
        if ptr != KM.INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, consumed, read, ";".join(self.events) or "-"

    # result -------------------------------------------------------------------------------------------
    def describe(self):
        mem = self.m.memory
        cap, ptr, length = struct.unpack("<QQQ", mem.bytes_at(RES, 24))
        if cap == NICHE:
            text = self.error(RES + 8)
            if self.sizes:
                raise X.Halt("live allocations after an error: %s" % self.sizes)
            return "err", text
        owned = {}
        if cap:
            if self.sizes.get(ptr) != cap * 32:
                raise X.Halt("hash vector allocation")
            owned[ptr] = cap * 32
        hashes = [short(mem.bytes_at(ptr + 32 * i, 32)) for i in range(length)]
        date, sod, ns = struct.unpack("<III", mem.bytes_at(RES + 0x110, 12))
        address = short(mem.bytes_at(RES + 0x11C, 20))
        tag = mem.read(RES + 0x18, 8)
        if tag == QC_TAG:
            parent = "qc" + self.qc(RES + 0x20, owned)
        else:
            tc = RES + 0x18
            word = mem.read(tc + TC["word"], 8)
            parent = "tc{%x qc%s votes=%s} extra=" % (
                word, self.qc(tc + TC["qc"], owned), self.map(tc + TC["map"], 104, owned))
            extra = RES + 0xA8
            parent += "-" if mem.read(extra, 8) == QC_TAG else "qc" + self.qc(extra, owned)
        if owned != self.sizes:
            raise X.Halt("live allocations are not exactly the result's: %s vs %s" % (owned, self.sizes))
        return "ok", "addr=%s hashes=%d/%d[%s] date=%d sod=%d ns=%d parent=%s" % (
            address, length, cap, ",".join(hashes), date, sod, ns, parent)

    def error(self, at):
        mem = self.m.memory
        res = mem.bytes_at(at, 32)
        if res[0] == 5:
            found = struct.unpack_from("<I", res, 4)[0]
            name, size, allowed = struct.unpack_from("<QQQ", res, 8)
            if allowed != RANGE01 or (name, size) not in [(n, 48) for n in OPTION_NAMES] + [(n, 11) for n in PARENT_NAMES]:
                raise X.Halt("variant error fields %#x %d %#x" % (name, size, allowed))
            text = bytes(self.img.blob[self.img.offset(name):self.img.offset(name) + size]).decode()
            return "UnexpectedVariant(%s,%d)" % (text, found)
        if res[0] == 17:
            cap, ptr, size = struct.unpack_from("<QQQ", res, 8)
            if self.sizes.pop(ptr, None) != cap:
                raise X.Halt("message allocation")
            return "OtherString(%s)" % mem.bytes_at(ptr, size).decode()
        return KM.error_text(res, 0)

    def qc(self, at, owned):
        mem = self.m.memory
        words = struct.unpack("<5Q", mem.bytes_at(at + QC["words"], 40))
        return "{%s %s votes=%s}" % (",".join("%x" % w for w in words), short(mem.bytes_at(at + QC["hash"], 32)),
                                     self.map(at + QC["map"], 96, owned))

    def entry(self, key_at, value_at, stride):
        """One surviving vote as kid:row after comparing every key and value byte with that input row."""
        mem = self.m.memory
        size = 65 if stride == 96 else 73
        return self.lookup(mem.bytes_at(key_at, 20), mem.bytes_at(value_at, size), stride)

    def lookup(self, key, value, stride):
        hits = self.rows.get((stride, key, value))
        if hits is None:
            raise X.Halt("container entry matches no input row: %s %s" % (key.hex(), value.hex()))
        return hits

    def map(self, at, stride, owned):
        mem = self.m.memory
        a, b, c, d = struct.unpack("<4Q", mem.bytes_at(at, 32))
        entries = []
        if a == NICHE:
            spec = NODES[stride]
            nodes = [0, 0]

            def node(p, level, parent, index):
                if mem.read(p + spec["parent"], 8) != parent:
                    raise X.Halt("parent pointer")
                if parent and mem.read(p + spec["pidx"], 2) != index:
                    raise X.Halt("parent index")
                n = mem.read(p + spec["len"], 2)
                size = spec["internal"] if level else spec["leaf"]
                if not 1 <= n <= 11 or self.sizes.get(p) != size or p in owned:
                    raise X.Halt("tree node")
                owned[p] = size
                nodes[1 if level else 0] += 1
                for i in range(n + 1):
                    if level:
                        node(mem.read(p + spec["edges"] + 8 * i, 8), level - 1, p, i)
                    if i < n:
                        entries.append(self.entry(p + spec["keys"] + 20 * i, p + spec["vals"] + spec["value"] * i, stride))
            node(b, c, 0, 0)
            if len(entries) != d:
                raise X.Halt("tree length")
            return "tree%d(%s)" % (d, ",".join(entries))
        cap, ptr, head, length = a, b, c, d
        if head or length > cap:
            raise X.Halt("ring head or length")
        if cap:
            if self.sizes.get(ptr) != cap * stride or ptr in owned:
                raise X.Halt("ring allocation")
            owned[ptr] = cap * stride
        for i in range(length):
            entries.append(self.entry(ptr + i * stride, ptr + i * stride + 0x18, stride))
        return "ring%d/%d(%s)" % (length, cap, ",".join(entries))


def short(data):
    """A repeated byte prints as that byte; anything else in full."""
    return "%02x*" % data[0] if len(set(data)) == 1 else data.hex()


# In-memory layout of the results, checked by the entries, words and hashes read back through it.
QC = {"map": 0x00, "words": 0x20, "hash": 0x48}
TC = {"qc": 0x00, "map": 0x68, "word": 0x88}
NODES = {96: QC_NODES,
         104: {"value": 80, "leaf": 0x458, "internal": 0x4B8, "parent": 0x370, "vals": 0, "keys": 0x378,
               "pidx": 0x454, "len": 0x456, "edges": 0x458}}


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint


def zigzag(v):
    return varint(((v << 1) ^ (v >> 63)) & M)


class Build:
    """Wire bytes plus the in-memory form of every vote row, so surviving entries can be identified."""

    def __init__(self):
        self.rows = {}

    def votes(self, kids, timed=False):
        out = varint(len(kids))
        for idx, kid in enumerate(kids):
            wire, (key, value) = KM.row("sig_map", kid, idx, 19)
            if timed:
                word = 0x1000 + idx
                wire = wire[:20] + varint(word) + wire[20:]
                value = struct.pack("<Q", word) + value
            self.rows[(104 if timed else 96, key, value)] = "%x:%d" % (kid, idx)
            out += wire
        return out

    def qc(self, kids, seed=1):
        words = (seed, 0xFA, 0xFB, 0x10000 * seed, (1 << 40) + seed)
        return b"".join(varint(w) for w in words) + bytes([0xC0 + seed]) * 32 + self.votes(kids)

    def tc(self, word, qc_kids, timed_kids, extra=None):
        out = varint(1) + varint(word) + self.qc(qc_kids, 2) + self.votes(timed_kids, True)
        return out + (b"\x00" if extra is None else b"\x01" + self.qc(extra, 3))


def head(hashes=0, secs=0, ns=0):
    return b"\xA5" * 20 + varint(hashes) + b"".join(bytes([0x10 + i]) * 32 for i in range(hashes)) + zigzag(secs) + varint(ns)


DAY = 86400
SECS = (0, -1, 1, 58, 59, 60, 119, -60, -61, 86399, 86400, 951782400 - 1, 951782400, 4107542399, 1735171200,
        -62135596800, -62135596801, -8334601228800, -8334601228801, 8210266876799, 8210266876800,
        ((1 << 31) - 1 - 719163) * DAY + 86399, ((1 << 31) - 719163) * DAY, (-(1 << 31) - 719163) * DAY,
        (-(1 << 31) - 719163) * DAY - 1, (1 << 63) - 1, -(1 << 63))
NANOS = (0, 250, 251, 999999999, 1000000000, 1999999999, 2000000000, 0xFFFFFFFF)


def shuffled(n, pool, seed):
    g = KM.Lcg(seed)
    return [g.next(pool) for _ in range(n)]


def full(b):
    return head(2, 119, 1500000000) + b.tc(7, [3, 1, 3], [5, 4], [9, 8])


def cases():
    out = []

    def add(kind, make, limit=None):
        b = Build()
        out.append((kind, make(b), limit, b.rows))
    # 1. Shapes: vectors, parents, the optional QC.
    for n in (0, 1, 3):
        add("shape", lambda b: head(n) + varint(0) + b.qc([]))
        add("shape", lambda b: head(n) + varint(0) + b.qc([3, 1, 3]))
        for extra in (None, [], [2, 1, 2]):
            add("shape", lambda b: head(n) + b.tc(0xFFFFFFFFFF, [2], [6, 5, 6], extra))
            add("shape", lambda b: head(n) + b.tc(0, [], [], extra))
    # 2. Every seconds/nanoseconds pair, before a minimal parent.
    for secs in SECS:
        for ns in NANOS:
            add("time", lambda b: head(1, secs, ns) + varint(0) + b.qc([]))
    # 3. Bad discriminants and markers at each integer.
    for tag in (2, 250, 251, 70000, 0xFFFFFFFF):
        add("tag", lambda b: head(1) + varint(tag) + bytes(80))
    for tag in (2, 0xFA, 0xFB, 0xFF):
        add("tag", lambda b: head(1) + b.tc(7, [1], [2])[:-1] + bytes([tag]) + bytes(80))
    for mark in (b"\xfd", b"\xfe", b"\xff"):
        for tail in (0, 1, 16):
            add("marker", lambda b: b"\xA5" * 20 + mark + bytes(tail))
            add("marker", lambda b: b"\xA5" * 20 + b"\x00" + mark + bytes(tail))
            add("marker", lambda b: b"\xA5" * 20 + b"\x00\x00" + mark + bytes(tail))
            add("marker", lambda b: head() + mark + bytes(tail))
            add("marker", lambda b: head() + b"\x00\x01" + mark + bytes(tail))
            add("marker", lambda b: head() + b"\x01" + mark + bytes(tail))
    # 4. Vote counts across the short sort, long sort and ring/tree thresholds, with and without repeats.
    for n in (20, 21, 64, 65, 66, 130):
        for seed, kids in ((0, list(range(n))[::-1]), (1, shuffled(n, max(2, n * 3 // 4), n))):
            add("qc_votes", lambda b: head() + varint(0) + b.qc(kids))
            add("tc_votes", lambda b: head() + b.tc(1, [], kids))
            add("extra_votes", lambda b: head() + b.tc(1, [], [], kids))
    add("fit64", lambda b: head() + varint(0) + b.qc(list(range(64)) + [5]))
    add("fit64", lambda b: head() + b.tc(1, [], list(range(64)) + [5]))
    # A later field fails while maps of both kinds are alive.
    big = list(range(70))
    for q, t in ((big, big), (big, [1]), ([1], big), ([], [])):
        add("late", lambda b: head(1) + b.tc(1, q, t)[:-1] + b"\x07")
        add("late", lambda b: head(1) + b.tc(1, q, t, [1, 2])[:-1])
    add("late", lambda b: head(1) + b.tc(1, big, [1, 2])[:-2])
    # 5. The full header cut at every byte, then under every limit.
    b = Build()
    raw = full(b)
    out.append(("full", raw, None, b.rows))
    for cut in range(len(raw)):
        out.append(("cut", raw[:cut], None, b.rows))
    for limit in range(0, 1400):
        out.append(("limit", raw, limit, b.rows))
    # The same around a quorum parent: only the limits.
    b2 = Build()
    raw2 = head(1, -1, 0) + varint(0) + b2.qc([2, 1])
    for limit in range(0, 700):
        out.append(("limit_qc", raw2, limit, b2.rows))
    return out


def refusal_cases():
    out = []
    b = Build()
    raw = full(b)
    out += [("refuse", raw, n, b.rows) for n in range(1, 12)]
    b = Build()
    raw = head(1) + b.tc(1, list(range(70)), list(range(70)), list(range(70)))
    out += [("refuse_big", raw, n, b.rows) for n in range(1, 40)]
    return out


HEADER = "kind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
ERRORS = (X.Halt, X.EvidenceError, X.Panicked, KeyError, struct.error, IndexError)
ORDERED = ("limit", "limit_qc", "refuse", "refuse_big")  # stop after three rows that succeed


def jobs():
    out = [(kind, raw, limit, None, rows) for kind, raw, limit, rows in cases()]
    return out + [(kind, raw, None, n, rows) for kind, raw, n, rows in refusal_cases()]


def run_job(img, plain, copy, job, patches=None):
    kind, raw, limit, refuse, rows = job
    h = plain if refuse is None else Harness(img, patches, refuse)
    status, output, consumed, read, calls = h.run_header(copy, raw, limit, rows)
    return status, "\t".join((copy, kind, raw.hex() or "-", "-" if limit is None else str(limit),
                              "-" if refuse is None else str(refuse), status, output, str(consumed),
                              str(read), calls))


def run_part(args):
    """One process's share: (copy, kind or None for the rest, stride, offset)."""
    copy, kind, stride, offset = args
    img = X.load_image()
    plain = Harness(img)
    SEEN.clear()
    out, good = [], 0
    todo = [(i, j) for i, j in enumerate(jobs()) if (j[0] == kind if kind else j[0] not in ORDERED)]
    for i, job in todo[offset::stride]:
        status, line = run_job(img, plain, copy, job)
        if status == "ok":
            good += 1
            if kind in ("refuse", "refuse_big"):
                break  # the refusal index is past the last allocation
        out.append((i, line))
        if kind and good == 3:
            break
    return copy, out, set(SEEN)


def generate(processes=4):
    from multiprocessing import Pool
    parts = [(copy, kind, 1, 0) for copy in COPIES for kind in ORDERED]
    parts += [(copy, None, 6, k) for copy in COPIES for k in range(6)]
    rows, seen = [], set()
    with Pool(processes) as pool:
        for copy, out, part in pool.imap_unordered(run_part, parts):
            rows += [(list(COPIES).index(copy), i, line) for i, line in out]
            seen |= part
    return [line for _, _, line in sorted(rows)], seen


# One-byte edits: (copy, address, from, to, label, kinds of rows to rerun). Each must change rows.
MUTANTS = (
    ("lower", 0x2CDC165, 0x14, 0x15, "address claim 20 -> 21", ("limit_qc",)),
    ("lower", 0x26E2C58, 0x08, 0x04, "seconds claim 8 -> 4", ("limit_qc",)),
    ("lower", 0x26E2CCD, 0x80, 0x81, "seconds per day 86400 -> 86401", ("time",)),
    ("lower", 0x26E2D16, 0x3B, 0x3C, "days from year 1 to 1970 719163 -> 719164", ("time",)),
    ("lower", 0x26E2D2A, 0xFF, 0xFE, "nanoseconds bound 1999999999 -> 1999999998", ("time",)),
    ("lower", 0x26E2D36, 0x00, 0x01, "leap-second threshold 10^9 -> 10^9 + 1", ("time",)),
    ("lower", 0x26E2D46, 0xEB, 0xEC, "leap-second residue 59 -> other", ("time",)),
    ("lower", 0x2CDC253, 0x01, 0x02, "parent tag of a timeout 1 -> 2", ("shape", "tag")),
    ("lower", 0x2E3C4C7, 0x40, 0x3F, "QC votes: ring up to 64 -> up to 63", ("qc_votes", "fit64")),
    ("lower", 0x2E3C859, 0x40, 0x41, "timeout votes: ring up to 64 -> up to 65", ("tc_votes", "fit64")),
    ("lower", 0x232B3D1, 0x01, 0x02, "optional QC: Some tag 1 -> 2", ("shape",)),
    ("upper", 0x581FEDB, 0x14, 0x15, "address claim 20 -> 21", ("limit_qc",)),
    ("upper", 0x4ECE8A8, 0x08, 0x04, "seconds claim 8 -> 4", ("limit_qc",)),
    ("upper", 0x4ECE91D, 0x80, 0x81, "seconds per day 86400 -> 86401", ("time",)),
    ("upper", 0x4ECE966, 0x3B, 0x3C, "days from year 1 to 1970 719163 -> 719164", ("time",)),
    ("upper", 0x4ECE97A, 0xFF, 0xFE, "nanoseconds bound 1999999999 -> 1999999998", ("time",)),
    ("upper", 0x4ECE986, 0x00, 0x01, "leap-second threshold 10^9 -> 10^9 + 1", ("time",)),
    ("upper", 0x4ECE996, 0xEB, 0xEC, "leap-second residue 59 -> other", ("time",)),
    ("upper", 0x59D5FA0, 0x01, 0x02, "parent tag of a timeout 1 -> 2", ("shape", "tag")),
    ("upper", 0x4DE64F1, 0x40, 0x3F, "QC votes: ring up to 64 -> up to 63", ("qc_votes", "fit64")),
    ("upper", 0x4E051E1, 0x01, 0x02, "optional QC: Some tag 1 -> 2", ("shape",)),
)


def run_mutant(args):
    index, reference = args
    copy, va, original, replacement, label, kinds = MUTANTS[index]
    img = X.load_image()
    patches = {va: replacement}
    plain = Harness(img, patches)
    changed = total = 0
    for job in jobs():
        if job[0] not in kinds:
            continue
        try:
            _, line = run_job(img, plain, copy, job, patches)
        except ERRORS as exc:
            line = "halt %s" % exc
        if job[0] in ORDERED and line not in reference and not line.startswith("halt") and line.split("\t")[5] == "ok":
            break  # past the recorded limits
        total += 1
        changed += line not in reference
        if job[0] in ORDERED and changed > 20:
            break
    return {"copy": copy, "va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
            "label": label, "changed_rows": changed, "rows": total}


def share_inputs(lines):
    """Write an input that is a prefix of the last one written in full as ^N, its first N bytes."""
    out, last = [], None
    for line in lines:
        kind, raw, rest = line.split("\t", 2)
        if last is not None and raw != "-" and len(raw) > 8 and last.startswith(raw):
            raw = "^%d" % (len(raw) // 2)
        elif raw != "-":
            last = raw
        out.append("\t".join((kind, raw, rest)))
    return out


def check_bindings(img):
    extents = KM.check_bindings(img)
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    for start in [*CODECS["lower"], *CODECS["upper"], *SHARED, *DISCOVERED]:
        extents[start] = img.exact_fde(start)[1]
    for copy, va, original, _, label, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x (%s)" % (va, original, label))
    data = bytes(img.blob[img.offset(TEMPLATE):img.offset(TEMPLATE) + 30])
    if data != b"\x12invalid time secs=\xc0\x07 nsecs=\xc0\x00":
        raise X.EvidenceError("time error template %r" % data)
    return extents


def coverage(img, extents, seen):
    out = {}
    for copy, names in list(CODECS.items()) + [("shared", SHARED)]:
        for start, name in names.items():
            starts = [r.va for r in X.decode_range(img, start, extents[start])]
            missed = [va for va in starts if va not in seen]
            if len(missed) == len(starts):
                raise X.EvidenceError("%#x never ran" % start)
            out["%#x" % start] = {"copy": copy, "role": name, "end": "%#x" % extents[start],
                                  "instructions": len(starts), "interpreted": len(starts) - len(missed)}
    return out


def main():
    from multiprocessing import Pool
    img = X.load_image()
    extents = check_bindings(img)
    lines, seen = generate()
    by_copy = {copy: [line.split("\t", 1)[1] for line in lines if line.startswith(copy + "\t")] for copy in COPIES}
    if by_copy["lower"] != by_copy["upper"]:
        a, b = next((p, q) for p, q in zip(by_copy["lower"], by_copy["upper"]) if p != q)
        raise X.EvidenceError("the two decoders disagree:\n%s\n%s" % (a, b))
    text = "\n".join([HEADER, *share_inputs(by_copy["lower"])]) + "\n"
    with Pool(4) as pool:
        controls = pool.map(run_mutant, [(i, frozenset(lines)) for i in range(len(MUTANTS))], chunksize=1)
    for row in controls:
        if not row["changed_rows"]:
            raise X.EvidenceError("mutant not detected: %s" % row)
    outcomes, kinds = {}, {}
    for line in by_copy["lower"]:
        f = line.split("\t")
        key = f[5].split("(")[0] if f[4] == "err" else f[4]
        outcomes[key] = outcomes.get(key, 0) + 1
        kinds[f[0]] = kinds.get(f[0], 0) + 1
    summary = {
        "target_sha256": X.SHA256, "rows_run": len(lines), "rows_written": len(by_copy["lower"]), "copies_agree": True, "outcomes_per_copy": outcomes,
        "rows_per_copy_by_kind": kinds, "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(img, extents, seen), "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT.write_text(text, encoding="utf-8")
        SUMMARY.write_text(blob, encoding="utf-8")
        print("WROTE %d rows" % len(by_copy["lower"]))
    elif OUT.read_text(encoding="utf-8") != text or SUMMARY.read_text(encoding="utf-8") != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows run (%d per decoder, the two agree on every one); outcomes per decoder %s; "
          "%d codec functions ran; %d of %d target mutants detected" % (
              len(lines), len(by_copy["lower"]), outcomes, len(summary["coverage"]), len(controls), len(MUTANTS)))
    return 0


def discover(img):
    """Development aid: add every unmodelled call target and GOT slot until all rows run."""
    global DISCOVERED
    rel = img.relative()
    for copy in COPIES:
        for job in jobs():
            if job[0] in ("cut", "limit", "limit_qc") and (job[2] or 0) % 50:
                continue
            while True:
                try:
                    run_job(img, Harness(img), copy, job)
                    break
                except X.Halt as exc:
                    hit = re.search(r"unmodelled call to (0x[0-9a-f]+)", str(exc))
                    ind = re.search(r"unmodelled indirect call at (0x[0-9a-f]+)", str(exc))
                    if not hit and not ind:
                        raise
                    if hit:
                        new = int(hit.group(1), 16)
                    else:
                        va = int(ind.group(1), 16)
                        code = bytes(img.blob[img.offset(va):img.offset(va) + 6])
                        if code[:2] == b"\xff\x15":
                            slot = va + 6 + struct.unpack_from("<i", code, 2)[0]
                            RELATIVE[slot] = new = rel[slot]
                            print("slot %#x -> %#x" % (slot, new), flush=True)
                        else:  # through a register: an element decoder argument
                            new = exc.regs[(code[2] & 7) + 8 if code[:2] == b"\x41\xff" else code[1] & 7]
                    if new in DISCOVERED:
                        raise
                    DISCOVERED += (new,)
                    print("added %#x (%s)" % (new, copy), flush=True)


if __name__ == "__main__":
    if "--discover" in sys.argv:
        discover(X.load_image())
        print("RELATIVE", {hex(k): hex(v) for k, v in RELATIVE.items()})
        print("DISCOVERED", [hex(a) for a in DISCOVERED])
        raise SystemExit(0)
    raise SystemExit(main())
