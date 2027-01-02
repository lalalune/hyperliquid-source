#!/usr/bin/env python3
"""RE-005 #3907: both #115 decoders of the gossip response run end to end, and their values are encoded again by #115.

  lower   0x2e466b0..0x2e469a9   (called by 0x26ff210)
  upper   0x5aac7c0..0x5aacc27
  encode  0x5822f70..0x58230b7   size pass 0x5aaac40, write pass 0x5aaa810

Response 0 is a result: a vector of client blocks (signature, header, optional commit proof, attachments) or one of
seven errors. Response 1 is a vector of peers that becomes a sorted map. Response 2 is an optional status. Everything
below the two entries is target code: the vector loops, the sorts, the map builders and the drop glue that runs when
a later field fails. A decoded value is described by the bytes that the target's own encoder gives for it, so no
native layout is assumed beyond the outer tag and the two container headers that `shape` reads.

The harness of RE-005-i3907-block-size-emulation (and through it the header and keyed-map harnesses: allocator and mem
doubles, GOT bindings) is imported after checking its digest. The ELF is read as data after its SHA-256 check
(tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py --write  # regenerate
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

BS_PATH = ROOT / "research/work-items/RE-005-i3907-block-size-emulation/verify.py"
BS_SHA256 = "ed9d7f3f536dcdb5821d38879ef5b47ca7647b7c239c2cb139a2f295eaa5c330"
if hashlib.sha256(BS_PATH.read_bytes()).hexdigest() != BS_SHA256:
    raise SystemExit("block-size harness digest changed: %s" % BS_PATH)
_spec = importlib.util.spec_from_file_location("block_size_harness", BS_PATH)
BS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BS)
BH, KM = BS.BH, BS.KM

ROWS = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"
ENTRY = {"lower": 0x2E466B0, "upper": 0x5AAC7C0}
ENCODER = 0x5822F70
CODECS = {
    "lower": {
        0x2E466B0: "gossip response", 0x2E464F0: "client-blocks error", 0x2CE1730: "status",
        0x2DD2980: "peer map", 0x232CD90: "Vec of peers", 0x26E5710: "peer",
        0x232DAE0: "Vec of client blocks", 0x27073E0: "client block", 0x282DAA0: "block", 0x2831880: "commit proof",
        0x232DD30: "Vec of attachments", 0x2E37230: "attachment", 0x232BD60: "Vec<u8>",
    },
    "upper": {
        0x5AAC7C0: "gossip response", 0x5AABD20: "status", 0x4DE6210: "peer map", 0x58251A0: "Vec of peers",
        0x5AAA460: "peer", 0x5824F20: "Vec of client blocks", 0x4FBAD90: "client block", 0x4FB7760: "block",
        0x4FBB010: "commit proof", 0x5824840: "Vec of attachments", 0x4E04E90: "attachment",
    },
}
# Other target functions that the rows reach, and GOT slots beyond the imported harnesses' (found with --discover).
RELATIVE = {0x64E7F80: 0x5822710, 0x64E8678: 0x4F3A610, 0x64EB548: 0x4E880E0, 0x64E52D8: 0x4F3AC90, 0x64E4F98: 0x5A8D7C0,
            0x64E4FA0: 0x5A8B3E0, 0x64E7F88: 0x5822700}
DISCOVERED = (
    0x5AAAC40, 0x58220E0, 0x5AAA810, 0x5821F30, 0x5822B90, 0x5822910, 0x5AA9710, 0x5AA9850, 0x24D6E80, 0x5826F50,
    0x58272E0, 0x580BBF0, 0x2CD7BB0, 0x5822710, 0x5AAA630, 0x5821340, 0x26CA410, 0x53EF680, 0x4F3A610, 0x4F99E70,
    0x4E880E0, 0x5403600, 0x4E62C00, 0x23A3800, 0x22C48D0, 0x4F3AC90, 0x4FA4110, 0x1D0E4D0, 0x2673500, 0x52014F0,
    0x5200490, 0x515D170, 0x5AD1040, 0x4CBD730, 0x4D58320, 0x4C93C20, 0x4FB64C0, 0x58292C0, 0x5967F70, 0x5967290,
    0x58223A0, 0x5822370, 0x4ECACB0, 0x59668D0, 0x58275B0, 0x5B56F70, 0x4FB65F0, 0x59681D0, 0x5967060, 0x58221E0,
    0x5822260, 0x4ECABA0, 0x5966A30, 0x58265D0, 0x4E055D0, 0x5B56E10, 0x5AB7F10, 0x4DE6670, 0x58267A0, 0x4E05550,
    0x4DE66A0, 0x58263C0, 0x4E05700, 0x5829210, 0x22FDB10, 0x5A8D7C0, 0x5A4FC50, 0x5A4C3B0, 0x5A59DF0, 0x2325AB0,
    0x5B4C550, 0x5201150, 0x58223D0, 0x51FFAA0, 0x5200810, 0x542C7D0, 0x51FFDE0, 0x2780350, 0x5A8B3E0, 0x4F34080,
    0x277FAF0, 0x4F33110, 0x5822700,
)
SCOPE = {**CODECS["lower"], **CODECS["upper"], ENCODER: "gossip response, sized encoder"}
M = (1 << 64) - 1
NICHE = 1 << 63
RES, OUT, RES_SIZE = BS.RES, X.HEAP_BASE + 0x600, 0x30
SUITE = JOBS = None  # the packet module and its inputs; set before the worker processes fork
SEEN = set()  # instructions that ran, over both copies and the encoder
ERRORS = (X.Halt, X.EvidenceError, X.Panicked, KeyError, struct.error, IndexError)


class Harness(BS.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse)
        self.m.real |= frozenset((*SCOPE, *DISCOVERED))
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target

    def go(self, phase, entry, args):
        self.m.seen = set()
        try:
            return self.m.run(entry, args)
        except X.Halt as exc:
            exc.regs = list(self.m.regs)
            raise
        finally:
            SEEN.update(self.m.seen)

    def text(self, at, size):
        return bytes(self.img.blob[self.img.offset(at):self.img.offset(at) + size]).decode()

    def error(self, at):
        mem = self.m.memory
        res = mem.bytes_at(at, 32)
        if res[0] == 5:  # the allowed variants are a static: Range (0), then the first and the last
            found = struct.unpack_from("<I", res, 4)[0]
            name, size, allowed = struct.unpack_from("<QQQ", res, 8)
            kind, low, high = struct.unpack("<QII", self.img.blob[self.img.offset(allowed):self.img.offset(allowed) + 16])
            if kind:
                raise X.Halt("allowed variants of kind %d" % kind)
            return "UnexpectedVariant(%s,%d,%d..%d)" % (self.text(name, size), found, low, high)
        if res[0] in (1, 17):
            return super().error(at)
        if res[0] == 8:
            return "InvalidBooleanValue(%d)" % res[1]
        return KM.error_text(res, 0)

    def decode(self, copy, raw, limit):
        m = self.m
        m.memory.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, None
        m.memory.put_bytes(RES, b"\x5a" * RES_SIZE)
        if raw:
            m.memory.put_bytes(KM.INPUT, raw)
        m.memory.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, KM.INPUT, len(raw), 0))
        try:
            self.go(copy, ENTRY[copy], {X.RDI: RES, X.RSI: KM.DEC})
            if m.memory.read(RES, 8) == 5:
                status, output = "err", self.error(RES + 8)
                if self.sizes:
                    raise X.Halt("live allocations after an error: %s" % self.sizes)
            else:
                status, output = "ok", self.shape()
        except KM.NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(KM.DEC, 40))
        if ptr != KM.INPUT + len(raw) - left:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, len(raw) - left, read, ";".join(self.events) or "-"

    def shape(self):
        """Outer tag, container form, length and capacity."""
        mem = self.m.memory
        tag, a, b, c, d = struct.unpack("<5Q", mem.bytes_at(RES, 40))
        if tag == 3:
            return "client_error" if a & 0xFFFFFFFF else "clients %d/%d" % (d, b)
        if tag == 4:
            return "peers tree %d" % d if a == NICHE else "peers ring %d/%d" % (d, a)
        if tag > 2:
            raise X.Halt("response tag %d" % tag)
        return "status"

    def encode(self):
        """0x5822f70 on the decoded value: its bytes. The value itself must not change."""
        mem, before = self.m.memory, dict(self.sizes)
        held = {at: mem.bytes_at(at, n) for at, n in before.items() if n}
        value = mem.bytes_at(RES, RES_SIZE)
        self.events, self.refuse = [], None
        if self.go("encode", ENCODER, {X.RDI: OUT, X.RSI: RES, X.RDX: 0, X.RCX: 0}) != OUT:
            raise X.Halt("result pointer")
        tag, cap, ptr, n = struct.unpack("<4Q", mem.bytes_at(OUT, 32))
        if tag != 8 or n != cap or self.events != ["malloc(%d)" % cap] or self.sizes.pop(ptr) != cap:
            raise X.Halt("encoder result")
        if self.sizes != before or mem.bytes_at(RES, RES_SIZE) != value or any(mem.bytes_at(at, len(b)) != b for at, b in held.items()):
            raise X.Halt("the encoder changed the value")
        return mem.bytes_at(ptr, n)


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint
WIDTHS = (0, 250, 251, 65535, 65536, (1 << 32) - 1, 1 << 32, M)


def attachments(lengths):
    return varint(len(lengths)) + b"".join(bytes([0x70 + i & 0xFF]) * 32 + varint(n) + BS.payload(i, n) for i, n in enumerate(lengths))


def proof(b, secs=5, parent=None):
    return b"\x01" + BS.signature(1) + BH.head(1, secs, 7) + (parent or varint(0) + b.qc([4])) + b.qc([2, 1, 2])


def client(b, k=0, hashes=1, secs=119, ns=1, parent=None, commit=b"\x00", rows=()):
    return BS.signature(k) + BH.head(hashes, secs, ns) + (parent or varint(0) + b.qc([1])) + commit + attachments(rows)


def clients(*rows):
    return b"\x00\x00" + varint(len(rows)) + b"".join(rows)


def peer(kid, value, flag=1, tag=b"\x00"):
    return tag + struct.pack(">I", kid * 0x01000193 & 0xFFFFFFFF) + bytes([flag]) + varint(value)


def peers(kids):
    return b"\x01" + varint(len(kids)) + b"".join(peer(k, 1000 + i, i & 1) for i, k in enumerate(kids))


def status(fields, round_):
    return b"\x02\x01" + b"".join(varint(f) for f in fields) + (b"\x00" if round_ is None else b"\x01" + varint(round_))


def samples(b):
    """One small input per arm; each is cut at every byte, run under every limit and with every allocation refused."""
    two = clients(client(b, commit=proof(b), rows=(0, 3)),
                  client(b, 1, parent=b.tc(7, [3, 1], [5], [9]), rows=(2,)))
    return {"clients": two, "peers": peers([3, 1, 3, 2]), "status": status((1, 251, 65536, M), 1 << 33), "error": b"\x00\x01\x05\xfb\x01\x01\x07"}


def cases():
    out = []
    b = BH.Build()

    def add(kind, raw, limit=None, refuse=None):
        out.append((kind, raw, limit, refuse))
    # 1. Every variant byte, and each kind of wrong one.
    for tag in range(9):
        add("error", b"\x00\x01" + bytes([tag]) + b"\x05\x06")
    for word in WIDTHS:
        for tag in (1, 5, 6):
            add("error", b"\x00\x01" + bytes([tag]) + varint(word) + varint(M - word))
    for raw in (b"\x03", b"\xfa", b"\xfb\x00\x01", b"\xfc\xff\xff\xff\xff", b"\xfd" + bytes(8), b"\xfe", b"\xff", b"\xfb\x02\x00\x00",
                b"\x00\x02", b"\x00\xfc\x00\x00\x00\x80", b"\x00\xfd" + bytes(8), b"\x00\x01\xfb\x03\x00", b"\x00\x01\xfe",
                b"\x00\x01\x01\xfe", b"\x00\x01\x05\x01\xff", b"\x02\x02", b"\x02\xff", b"\x02\x01\x01\x02\x03\x04\x02",
                b"\x02\x01\x01\x02\x03\x04\x01\xfe", b"\x02\x01\xfe", b"\x01\xfe", b"\x00\x00\xff"):
        add("variant", raw)
    # 2. Status.
    add("status", b"\x02\x00")
    for i, word in enumerate(WIDTHS):
        add("status", status([WIDTHS[(i + k) % 8] for k in range(4)], None))
        add("status", status([WIDTHS[(i * 3 + k) % 8] for k in range(4)], word))
    # 3. Peers: ring and tree, short and long sorts, repeated keys, bad rows.
    for n in (0, 1, 2, 3, 20, 21, 40, 63, 64, 65, 66, 130, 200):
        add("peers", peers(list(range(n))))
        if n > 1:
            add("peers", peers(list(range(n))[::-1]))
            add("peers", peers(BH.shuffled(n, max(2, n * 3 // 4), n)))
            add("peers", peers(BH.shuffled(n * 2, n, n + 1)))
    for word in WIDTHS:
        add("peers", b"\x01\x01" + peer(9, word))
    for row in (peer(1, 5, 2), peer(1, 5, 255), peer(1, 5, 1, b"\x01"), peer(1, 5, 1, b"\xfb\x00\x00"), peer(1, 5, 1, b"\xfe")):
        add("peer_error", b"\x01\x03" + peer(2, 7) + row + peer(4, 1))
    # 4. Client blocks: both parents, the proof, attachments, several rows.
    qc = lambda kids: varint(0) + b.qc(kids)  # noqa: E731
    add("clients", clients())
    for rows in ((), (0,), (1,), (250,), (251,), (65536,), (3,) * 17, (0,) * 251):
        add("clients", clients(client(b, rows=rows)))
    for commit in (b"\x00", proof(b), proof(b, -1, b.tc(3, [1], [2], None)), proof(b, 0, b.tc(3, [], [2, 1], [7]))):
        for parent in (qc([]), qc([2, 1, 2]), b.tc(9, [2], [6, 5, 6], None), b.tc(9, [2], [6, 5, 6], [2, 1, 2])):
            for hashes in (0, 2):
                add("clients", clients(client(b, 1, hashes, 60, 250, parent, commit, (5,))))
    for n in (2, 3, 7, 40):
        add("clients", clients(*[client(b, i & 1, i % 3, i, i, None, proof(b, i) if i % 3 == 1 else b"\x00", (i,) * (i % 4)) for i in range(n)]))
    for n in (64, 65, 90):
        kids = BH.shuffled(n * 2, n, n)
        full = list(range(n))
        add("clients", clients(client(b, parent=qc(full), commit=proof(b, 1, b.tc(1, full, kids, full)))))
        add("clients", clients(client(b, parent=b.tc(1, full, full, kids), commit=proof(b, 1, qc(full)), rows=(9,))))
        # the same vote maps in a value that is dropped, because the last attachment is cut off
        add("clients", clients(client(b, parent=b.tc(1, full, full, full), commit=proof(b, 1, b.tc(1, full, full, full)), rows=(9,)))[:-1])
    # 5. Wrong bytes inside a client block: option byte, time, parent tag, lengths.
    good = client(b, commit=proof(b), rows=(4,))
    for bad in (client(b, commit=b"\x02"), client(b, ns=2_000_000_000), client(b, secs=1 << 60), client(b, parent=b"\x02"),
                client(b, commit=proof(b, 1 << 60)), client(b, commit=proof(b, 1, b"\x05")),
                client(b, commit=proof(b), rows=())[:-1] + varint(M), client(b, commit=proof(b), rows=())[:-1] + varint(1 << 59),
                client(b, rows=())[:-1] + b"\x01" + bytes(32) + varint(M), client(b, rows=())[:-1] + b"\x01" + bytes(32) + varint(1 << 63),
                client(b, rows=())[:-1] + b"\x01" + bytes(32) + varint(9) + b"abc", client(b, rows=())[:-1] + b"\xff"):
        add("client_error", clients(good, bad))
        add("client_error", clients(bad))
    for count in (2, 1 << 20, 1 << 59, 1 << 60, 1 << 61, 1 << 63, M):
        add("count", b"\x00\x00" + varint(count) + good)
        add("count", b"\x01" + varint(count) + peer(1, 2))
    for secs in (58, 59, -1, 60):
        for ns in (999_999_999, 1_000_000_000, 1_999_999_999):
            add("time", clients(client(b, 1, 0, secs, ns)))
    # 6. The samples.
    for name, raw in samples(b).items():
        add("full", raw)
        for at in range(len(raw)):  # every byte replaced by one that is wrong as a marker, a presence octet or a length
            add("marker", raw[:at] + b"\xfe" + raw[at + 1:])
        for n in range(len(raw)):
            add("cut", raw[:n])
        for n in range(6000):
            add("limit/" + name, raw, n)
        for n in range(1, 100):
            add("refuse/" + name, raw, None, n)
    return out


HEADER = "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tencoded\tcalls"


def brief(calls):
    """malloc(96);calloc(5);dealloc(96) as m96 z5 f96; consecutive repeats as 3*m96."""
    words = [w.replace("calloc(", "z").replace("dealloc(", "f").replace("realloc(", "r").replace("malloc(", "m").rstrip(")") for w in calls.split(";")]
    if calls and any(not re.fullmatch(r"[mzfr][0-9]+", w) for w in words):
        raise ValueError("unknown allocation call in %r" % (calls,))
    out = []
    for w in words:
        if out and out[-1][0] == w:
            out[-1][1] += 1
        else:
            out.append([w, 1])
    return " ".join(w if n == 1 else "%d*%s" % (n, w) for w, n in out)


def run_job(img, plain, job, patches=None):
    """Both copies on one input: one line, after checking that they agree on every column."""
    kind, raw, limit, refuse = job
    lines = []
    for copy in ENTRY:
        h = plain if refuse is None else Harness(img, patches, refuse)
        state, output, consumed, read, calls = h.decode(copy, raw, limit)
        encoded = h.encode() if state == "ok" else None
        lines.append("\t".join((
            kind, raw.hex() or "-", "-" if limit is None else str(limit), "-" if refuse is None else str(refuse), state, output,
            str(consumed), str(read), "-" if encoded is None else "=" if encoded == raw else encoded.hex(), brief(calls))))
    if lines[0] != lines[1]:
        raise X.Halt("copies differ:\n%s\n%s" % tuple(line[-600:] for line in lines))
    return state, lines[0]


def ordered(kind):
    return "/" in kind


def branches(img, starts):
    """Conditional branches of these functions: address of the condition byte -> (branch, function)."""
    out = {}
    for start in starts:
        for row in X.decode_range(img, start, img.exact_fde(start)[1]):
            code = img.blob[img.offset(row.va):img.offset(row.va) + 2]
            if 0x70 <= code[0] < 0x80:
                out[row.va] = (row.va, start)
            elif code[0] == 0x0F and 0x80 <= code[1] < 0x90:
                out[row.va + 1] = (row.va, start)
    return out


def run_part(args):
    kind, stride, offset = args
    suite = SUITE
    img = X.load_image()
    plain = suite.Harness(img)
    points = [va for va, _ in branches(img, suite.SCOPE).values()]
    ran, reach = set(), {}
    out, good = [], 0
    todo = [(i, j) for i, j in enumerate(JOBS) if (j[0] == kind if kind else not ordered(j[0]))]
    for i, job in todo[offset::stride]:
        SEEN.clear()
        state, line = suite.run_job(img, plain, job)
        if ordered(job[0]) and state == "ok":  # nothing changes past the first success
            good += 1
            if job[3] is not None:
                break
        ran |= SEEN
        for va in points:
            if va in SEEN:
                reach.setdefault((va, job[0]), []).append((len(job[1]), i))
        out.append((i, line))
        if good == 3:
            break
    return out, ran, {k: spread(v) for k, v in reach.items()}


def spread(hits):
    """Up to six of the inputs that reach a branch, from the shortest to the longest."""
    hits = sorted(set(hits))
    return [hits[k * (len(hits) - 1) // 5] for k in range(6)] if len(hits) > 6 else hits


def generate(suite, processes=4):
    from multiprocessing import Pool
    sweeps = sorted({j[0] for j in JOBS if ordered(j[0])})
    parts = [(None, 24, k) for k in range(24)] + [(kind, 1, 0) for kind in sweeps]
    rows, ran, reach = [], set(), {}
    with Pool(processes) as pool:
        for out, seen, part in pool.imap_unordered(run_part, parts, chunksize=1):
            rows += out
            ran |= seen
            for k, v in part.items():
                reach.setdefault(k, []).extend(v)
    picks = {}
    for (va, _), hits in reach.items():
        picks.setdefault(va, set()).update(spread(hits))
    return ["%d\t%s" % row for row in sorted(rows)], ran, picks


def run_mutant(args):
    """One conditional branch inverted: the first input, shortest first, whose line changes."""
    at, byte, picks, lines = args
    suite = SUITE
    img = X.load_image()
    patches = {at: byte ^ 1}
    plain = suite.Harness(img, patches)
    plain.m.step_limit = 3_000_000
    for _, i in sorted(picks):
        try:
            if suite.run_job(img, plain, JOBS[i], patches)[1] != lines[i]:
                return i
        except (*ERRORS, KM.NoReturn):
            return i
    return None


def check_bindings(img, suite):
    extents = BS.check_bindings(img)
    rel = img.relative()
    for slot, target in suite.RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    for start in (*suite.SCOPE, *suite.DISCOVERED):
        extents[start] = img.exact_fde(start)[1]
    return extents


def coverage(img, suite, extents, seen):
    out = {}
    for start in (*suite.SCOPE, *suite.DISCOVERED):
        starts = [r.va for r in X.decode_range(img, start, extents[start])]
        missed = [va for va in starts if va not in seen]
        if len(missed) == len(starts):
            raise X.EvidenceError("%#x never ran" % start)
        out["%#x" % start] = row = {"end": "%#x" % extents[start], "instructions": len(starts),
                                    "interpreted": len(starts) - len(missed)}
        if start in suite.SCOPE:
            row.update(role=suite.SCOPE[start], not_run=["%#x" % va for va in missed])
    return out


def main(suite):
    from multiprocessing import Pool
    img = X.load_image()
    extents = check_bindings(img, suite)
    lines, seen, picks = generate(suite)
    text = "\n".join([suite.HEADER, *BS.share_inputs(lines)]) + "\n"
    numbered = {int(line.split("\t", 1)[0]): line.split("\t", 1)[1] for line in lines}
    points = {at: va for at, (va, _) in branches(img, suite.SCOPE).items() if va in picks}
    with Pool(4) as pool:
        hits = pool.map(run_mutant, [(at, img.blob[img.offset(at)], picks[va], {i: numbered[i] for _, i in picks[va]})
                                     for at, va in points.items()], chunksize=1)
    alive = ["%#x" % va for va, hit in zip(points.values(), hits) if hit is None]
    outcomes, kinds = {}, {}
    for line in lines:
        f = line.split("\t")
        key = f[6].split("(")[0] if f[5] == "err" else f[5]
        outcomes[key] = outcomes.get(key, 0) + 1
        kinds[f[1]] = kinds.get(f[1], 0) + 1
    table = coverage(img, suite, extents, seen)
    summary = {
        "target_sha256": X.SHA256, "rows": len(lines), "outcomes": outcomes, "rows_by_kind": kinds,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(), "coverage": table,
        "inverted_branches": len(points), "undetected": alive,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    files = suite.HERE / "vectors.tsv", suite.HERE / "verification.json"
    if "--write" in sys.argv:
        files[0].write_text(text)
        files[1].write_text(blob)
        print("WROTE")
    elif files[0].read_text() != text or files[1].read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    scope = [table["%#x" % start] for start in suite.SCOPE]
    print("OK: %d inputs; outcomes %s; %d of %d instructions of %d codec functions; %d of %d inverted branches detected" % (
        len(lines), outcomes, sum(c["interpreted"] for c in scope), sum(c["instructions"] for c in scope), len(scope),
        len(points) - len(alive), len(points)))
    return 0


def discover(img, suite, step=40):
    """Development aid: add every unmodelled call target and GOT slot until all rows run."""
    rel = img.relative()
    for i, job in enumerate(JOBS):
        if job[0].startswith("limit") and i % step or job[0].startswith("refuse") and job[3] > 60:
            continue
        while True:
            try:
                suite.run_job(img, suite.Harness(img), job)
                break
            except X.Halt as exc:
                hit = re.search(r"unmodelled call to (0x[0-9a-f]+)", str(exc))
                ind = re.search(r"unmodelled indirect call at (0x[0-9a-f]+)", str(exc))
                if not hit and not ind:
                    print("case", i, job[0], job[1].hex()[:200], job[2:])
                    raise
                if hit:
                    new = int(hit.group(1), 16)
                else:
                    va = int(ind.group(1), 16)
                    code = bytes(img.blob[img.offset(va):img.offset(va) + 6])
                    if code[:2] == b"\xff\x15":
                        slot = va + 6 + struct.unpack_from("<i", code, 2)[0]
                        suite.RELATIVE[slot] = new = rel[slot]
                        print("slot %#x -> %#x" % (slot, new), flush=True)
                    else:
                        new = exc.regs[(code[2] & 7) + 8 if code[:2] == b"\x41\xff" else code[1] & 7]
                if not new:  # an unbound slot was loaded into the register: bind those that this function loads
                    start, end = img.fde(va)[:2]
                    code = bytes(img.blob[img.offset(start):img.offset(end - 1) + 1])
                    for at in re.finditer(rb"[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code, re.S):
                        slot = start + at.start() + 7 + struct.unpack_from("<i", code, at.start() + 3)[0]
                        if slot in rel and slot not in suite.Harness(img).m.memory.statics:
                            suite.RELATIVE[slot] = rel[slot]
                            new = 1
                            print("slot %#x -> %#x" % (slot, rel[slot]), flush=True)
                    if new:
                        continue
                if new in suite.DISCOVERED or not new:
                    print("case", i, job[0], job[1].hex()[:200], job[2:])
                    raise
                suite.DISCOVERED += (new,)
                print("added %#x" % new, flush=True)


def start(suite):
    global SUITE, JOBS
    SUITE, JOBS = suite, suite.cases()
    if "--discover" not in sys.argv:
        return main(suite)
    try:
        discover(X.load_image(), suite)
    finally:
        print("RELATIVE", "{" + ", ".join("0x%X: 0x%X" % kv for kv in suite.RELATIVE.items()) + "}")
        print("DISCOVERED", "(" + ", ".join("0x%X" % a for a in suite.DISCOVERED) + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(start(sys.modules[__name__]))
