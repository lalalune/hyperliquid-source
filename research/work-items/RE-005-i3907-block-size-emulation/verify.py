#!/usr/bin/env python3
"""RE-005 #3907: a signed block row decoded by #115 0x5b56660 and then sized by #115 0x5861e30, both end to end.

  decode  0x5b56660..0x5b5694c   signature, header (0x59d5ea0), vector of shared byte buffers (0x5824c60, 0x4e05f10)
  size    0x5861e30..0x5861ec5   counter from zero, 0x5b569b0, returns the byte count

Each row decodes one wire input with target code, so the size pass reads a native value that #115 itself built:
ring or B-tree vote maps, the optional QC and the reference-counted payload buffers. The size pass then runs over it.
A second table starts the counter so that only `room` more bytes fit and records where 0x5b569b0 stops, for every
room from 0 to the full size: that fixes the order and the width of every single step of the counter. Some rows
move the live rows of a decoded ring so that they wrap around the buffer (same order).

The header harness of RE-005-i3907-block-header-emulation (allocator and mem doubles, GOT bindings, header
description) is imported after checking its digest. Recorded doubles are the same as there. The ELF is read as
data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-block-size-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-block-size-emulation/verify.py --write  # regenerate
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

BH_PATH = ROOT / "research/work-items/RE-005-i3907-block-header-emulation/verify.py"
BH_SHA256 = "719f458b98659b76c3e17052baa5c353c7ea2ca3b4d14f1d47abfe14bffe3548"
if hashlib.sha256(BH_PATH.read_bytes()).hexdigest() != BH_SHA256:
    raise SystemExit("block-header harness digest changed: %s" % BH_PATH)
_spec = importlib.util.spec_from_file_location("block_header_harness", BH_PATH)
BH = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BH)
KM = BH.KM

ROWS = HERE / "vectors.tsv"
STEPS = HERE / "overflow.tsv"
SUMMARY = HERE / "verification.json"
DECODER, SIZER, COUNTER = 0x5B56660, 0x5861E30, 0x5B569B0
DECODE = {0x5B56660: "signed block row", 0x5821020: "signature", 0x5824C60: "vector of shared buffers",
          0x4E05F10: "shared buffer", 0x5824B60: "Vec<u8>"}
SIZE = {
    0x5861E30: "size entry", 0x5B569B0: "signed block", 0x5829040: "signature and header", 0x59680A0: "signature",
    0x5966E40: "header", 0x4ECAA90: "timestamp", 0x5822460: "[u8; 32]", 0x5822160: "u32", 0x5822850: "u64 varint",
    0x5966770: "QC", 0x51FF410: "QC votes, tree", 0x5827400: "QC votes, ring", 0x4DE6640: "timeout votes",
    0x5200E60: "timeout votes, tree", 0x5827C90: "timeout votes, ring", 0x542CB90: "timeout vote",
    0x4E05940: "Option<QC>", 0x58222E0: "[u8; 20]",
}
CALLOC = 0x6355900
OVERFLOW = 0x1681DA0  # core::panicking::panic_const::panic_const_add_overflow(&Location)
RELATIVE = {0x64DF598: CALLOC, 0x64DF520: OVERFLOW, 0x64E4CB8: 0x5A8E7C0}  # calloc, slow drop of a shared buffer
DISCOVERED = (0x5A8E7C0, 0x5B1FC50, 0x5B1E320)  # drop glue: shared buffer, parent of the header, certificates
LOCATION = ("z_forks/bincode-fork/src/enc/write.rs", 78, 9)  # of every counter overflow in the size pass
M = (1 << 64) - 1
RES = BH.RES
CTR, CFG, ARG, SRES = X.HEAP_BASE + 0x700, X.HEAP_BASE + 0x720, X.HEAP_BASE + 0x740, X.HEAP_BASE + 0x760
SEEN = {"decode": set(), "size": set()}


class Harness(BH.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse, real=(*DECODE, *SIZE, *DISCOVERED))
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        self.m.slots[CALLOC] = self.calloc
        self.m.slots[OVERFLOW] = self.overflow

    def overflow(self, m):
        path, line, column = self.img.location(m.regs[X.RDI], self.img.relative())
        if (path[-len(LOCATION[0]):], line, column) != LOCATION:
            raise X.Halt("overflow Location %s:%d:%d" % (path, line, column))
        self.events.append("overflow")
        raise KM.NoReturn("overflow")

    def calloc(self, m):
        size = m.regs[X.RSI] * m.regs[X.RDI]
        self.events.append("calloc(%d)" % size)
        ptr = self.alloc(size)
        if ptr:
            m.memory.put_bytes(ptr, bytes(size))
        m.regs[X.RAX] = ptr

    def go(self, phase, entry, args):
        try:
            return self.m.run(entry, args)
        except X.Halt as exc:
            exc.regs = list(self.m.regs)
            raise
        finally:
            SEEN[phase].update(self.m.seen)

    def decode(self, raw, limit, rows):
        """Run 0x5b56660; leaves the value at RES and its allocations in self.sizes."""
        m = self.m
        m.memory.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, rows
        m.seen = set()
        m.memory.put_bytes(RES, b"\x5a" * 0x190)
        if raw:
            m.memory.put_bytes(KM.INPUT, raw)
        m.memory.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, KM.INPUT, len(raw), 0))
        try:
            self.go("decode", DECODER, {X.RDI: RES, X.RSI: KM.DEC})
            status, output = self.describe_row()
        except KM.NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(KM.DEC, 40))
        if ptr != KM.INPUT + len(raw) - left:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, len(raw) - left, read, ";".join(self.events) or "-"

    def error(self, at):
        if self.m.memory.read(at, 1) == 1:
            return "InvalidBytesLength"
        return super().error(at)

    def describe_row(self):
        mem = self.m.memory
        if mem.read(RES, 8) == BH.NICHE:
            return self.describe()
        cap, ptr, length = struct.unpack("<QQQ", mem.bytes_at(RES + 0x178, 24))
        owned, shown = {}, []

        def take(at, size):
            if self.sizes.get(at) != size or at in owned:
                raise X.Halt("payload allocation %#x" % size)
            owned[at] = size
        if cap:
            take(ptr, cap * 8)
        for i in range(length):
            shared = mem.read(ptr + 8 * i, 8)
            take(shared, 0x28)
            strong, weak, bcap, bptr, blen = struct.unpack("<5Q", mem.bytes_at(shared, 40))
            if (strong, weak) != (1, 1):
                raise X.Halt("reference counts")
            if bcap:
                take(bptr, bcap)
            if (mem.bytes_at(bptr, blen) if blen else b"") != payload(i, blen):
                raise X.Halt("payload bytes")
            shown.append("%d/%d" % (blen, bcap))
        every = dict(self.sizes)
        for at in owned:
            del self.sizes[at]
        status, header = self.describe()
        self.sizes = every
        limbs = struct.unpack("<8Q", mem.bytes_at(RES + 0x130, 64))
        return status, "sig=%s,%x payloads=%d/%d[%s] %s" % (
            ",".join("%x" % x for x in limbs), mem.read(RES + 0x170, 1), length, cap, ",".join(shown), header)

    def rotate(self, at, stride, by):
        """Move the live rows of the ring at `at` so that its head is `by`, keeping their order."""
        mem = self.m.memory
        cap, ptr, head, length = struct.unpack("<4Q", mem.bytes_at(at, 32))
        if cap >= BH.NICHE or head or not 0 < by < cap:
            raise X.Halt("not a ring with head 0")
        rows = [mem.bytes_at(ptr + stride * i, stride) for i in range(length)]
        for i, row in enumerate(rows):
            mem.put_bytes(ptr + stride * ((by + i) % cap), row)
        mem.write(at + 0x10, 8, by)

    def size(self):
        before = self.m.memory.bytes_at(RES, 0x190)
        self.events = []
        self.m.seen = set()
        out = self.go("size", SIZER, {X.RDI: RES})
        if self.events or self.m.memory.bytes_at(RES, 0x190) != before:
            raise X.Halt("the size pass changed the value or used the allocator")
        return out

    def room(self, room):
        """0x5b569b0 with a counter that has `room` bytes left: (status, bytes of room left at the stop)."""
        mem = self.m.memory
        self.events = []
        mem.put_bytes(ARG, struct.pack("<Q", RES))
        mem.put_bytes(CTR, struct.pack("<Q", M - room))
        mem.put_bytes(CFG, struct.pack("<QQQ", 0, 0, CTR))  # 0x5861e41..0x5861e49: tag 0, then &counter at +0x10
        self.m.seen = set()
        try:
            self.go("size", COUNTER, {X.RDI: SRES, X.RSI: ARG, X.RDX: CFG})
            if mem.read(SRES, 8) != 8:
                raise X.Halt("error word %#x" % mem.read(SRES, 8))
            status = "ok"
        except KM.NoReturn:
            if self.events != ["overflow"]:
                raise X.Halt("events %s" % self.events)
            status = "overflow"
        return status, M - mem.read(CTR, 8)


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint
LIMBS = ((1, 2, 3, 4, 5, 6, 7, 8), (0xFA, 0xFB, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, M, 0))


def payload(i, n):
    return bytes((i * 31 + j * 7 + 1) & 0xFF for j in range(n))


def signature(k):
    return b"".join(varint(x) for x in LIMBS[k]) + bytes([0x1B + k])


def payloads(lengths):
    return varint(len(lengths)) + b"".join(varint(n) + payload(i, n) for i, n in enumerate(lengths))


def head(hashes):
    """BH.head with up to 256 hashes."""
    if not 0 <= hashes <= 256:
        raise ValueError("hash count out of range: %r" % (hashes,))
    return b"\xA5" * 20 + varint(hashes) + b"".join(bytes([i]) * 32 for i in range(hashes)) + BH.zigzag(0) + varint(0)


def tc_with(b, kids_qc, kids_tc, extra):
    return b.tc(0xFB, kids_qc, kids_tc, extra)


def small(b):
    """Every kind of field once, in little space."""
    return signature(1) + BH.head(2, 119, 1500000000) + b.tc(7, [3, 1, 3], [5, 4], [9, 8]) + payloads([0, 3, 251])


# Seconds on both sides of each varint width after zigzag.
EDGES = tuple(sign * v - (sign < 0) for sign in (1, -1) for v in (125, 126, 32767, 32768, (1 << 31) - 1, 1 << 31))


def cases():
    out = []

    def add(kind, make, limit=None, rotate=()):
        b = BH.Build()
        out.append((kind, make(b), limit, None, rotate, b.rows))
    qc0 = lambda b: varint(0) + b.qc([1])  # noqa: E731
    # 1. Payload vectors: counts and lengths across the varint widths.
    for lengths in ([], [0], [1], [250], [251], [0, 0, 5], [65535], [65536], [1] * 250, [0] * 251, [3] * 300):
        add("payload", lambda b: signature(0) + BH.head(1) + qc0(b) + payloads(lengths))
    # 2. Header shapes, both parents, the optional QC, both signatures.
    for k in (0, 1):
        for n in (0, 1, 3, 251):
            add("shape", lambda b: signature(k) + head(n) + qc0(b) + payloads([2]))
        for extra in (None, [], [2, 1, 2]):
            add("shape", lambda b: signature(k) + BH.head(1) + tc_with(b, [2], [6, 5, 6], extra) + payloads([2]))
            add("shape", lambda b: signature(k) + BH.head(0) + tc_with(b, [], [], extra) + payloads([]))
    # 3. Timestamps that the decoder accepts, at every width and at both ends.
    for secs in BH.SECS + EDGES:
        for ns in (0, 250, 251, 65535, 65536, 999999999):
            add("time", lambda b: signature(0) + BH.head(0, secs, ns) + varint(0) + b.qc([]) + payloads([]))
    # 4. Vote containers: rings and B-trees of one and two levels, repeated signers.
    for n in (2, 11, 12, 20, 63, 64, 65, 66, 130, 200):
        for kids in (list(range(n))[::-1], BH.shuffled(n, max(2, n * 3 // 4), n)):
            add("qc_votes", lambda b: signature(0) + BH.head() + varint(0) + b.qc(kids) + payloads([1]))
            add("tc_votes", lambda b: signature(0) + BH.head() + b.tc(1, [], kids) + payloads([1]))
            add("extra_votes", lambda b: signature(0) + BH.head() + b.tc(1, [], [], kids) + payloads([1]))
    # 5. Non-minimal varints on the wire are sized in their shortest form.
    add("noncanonical", lambda b: signature(0) + b"\xA5" * 20 + b"\xfb\x01\x00" + bytes([0x10]) * 32
        + b"\xfd" + bytes(8) + b"\xfc" + bytes(4) + b"\xfb\x00\x00" + b.qc([1]) + b"\xfc\x01\x00\x00\x00"
        + b"\xfd" + struct.pack("<Q", 3) + payload(0, 3))
    # QC words of every width, so that their order shows in the stops.
    add("widths", lambda b: signature(1) + BH.head() + varint(0) + b"".join(varint(w) for w in (1 << 33, 3, 0x10000, 0xFB, 0))
        + b"\xC1" * 32 + b.votes([2, 1]) + payloads([4]))
    # 6. Wrapped rings: QC votes, timeout votes, optional QC votes.
    ten = list(range(10))
    for by in (1, 5, 9):
        add("wrapped", lambda b: signature(0) + BH.head() + varint(0) + b.qc(ten) + payloads([1]),
            rotate=((0x20, 96, by),))
        add("wrapped", lambda b: signature(0) + BH.head() + b.tc(1, ten, ten, ten) + payloads([1]),
            rotate=((0x18, 96, by), (0x18 + 0x68, 104, by), (0xA8, 96, by)))
    # 7. The small row cut at every byte, then under every limit up to the first three that succeed.
    b = BH.Build()
    raw = small(b)
    out.append(("full", raw, None, None, (), b.rows))
    out += [("cut", raw[:n], None, None, (), b.rows) for n in range(len(raw))]
    out += [("limit", raw, n, None, (), b.rows) for n in range(0, 3000)]
    # 8. Each allocation of the small row refused in turn.
    out += [("refuse", raw, None, n, (), b.rows) for n in range(1, 60)]
    return out


ORDERED = ("limit", "refuse")
SWEEPS = {"full": None, "widths": None, "payload": (5, 8), "shape": (1, 9, 10), "qc_votes": (12,), "tc_votes": (12,),
          "extra_votes": (2,), "wrapped": (1, 2, 5)}
HEADER = "case\tkind\tinput\tlimit\trefuse\trotate\tstatus\toutput\tconsumed\tbytes_read\tcalls\tsize"
STEP_HEADER = "case\troom\tstatus\tspent"
ERRORS = (X.Halt, X.EvidenceError, X.Panicked, KeyError, struct.error, IndexError)


def swept(jobs):
    """Case numbers whose every room is run."""
    out, nth = [], {}
    for i, job in enumerate(jobs):
        nth[job[0]] = nth.get(job[0], -1) + 1
        pick = SWEEPS.get(job[0], ())
        if pick is None or nth[job[0]] in pick:
            out.append(i)
    return out


def run_job(img, plain, i, job, patches=None):
    kind, raw, limit, refuse, rotate, rows = job
    h = plain if refuse is None else Harness(img, patches, refuse)
    status, output, consumed, read, calls = h.decode(raw, limit, rows)
    size = "-"
    if status == "ok":
        for at, stride, by in rotate:
            h.rotate(RES + at, stride, by)
        size = str(h.size())
    return h, status, "\t".join((
        str(i), kind, raw.hex() or "-", "-" if limit is None else str(limit), "-" if refuse is None else str(refuse),
        ",".join("%x+%d" % (at, by) for at, _, by in rotate) or "-", status, output, str(consumed), str(read), calls, size))


def run_part(args):
    kind, stride, offset = args
    img = X.load_image()
    plain = Harness(img)
    for part in SEEN.values():
        part.clear()
    out, steps, good = [], [], 0
    jobs = cases()
    sweep = frozenset(swept(jobs))
    todo = [(i, j) for i, j in enumerate(jobs) if (j[0] == kind if kind else j[0] not in ORDERED)]
    for i, job in todo[offset::stride]:
        h, status, line = run_job(img, plain, i, job)
        if status == "ok" and job[0] in ORDERED:
            good += 1
            if job[0] == "refuse":
                break
        out.append((i, line))
        if good == 3:
            break
        if i in sweep:
            total = int(line.rsplit("\t", 1)[1])
            for room in range(total + 2):
                steps.append((i, room, *h.room(room)))
    return out, steps, {k: set(v) for k, v in SEEN.items()}


def generate(processes=4):
    from multiprocessing import Pool
    parts = [(None, 24, k) for k in range(24)] + [(kind, 1, 0) for kind in ORDERED]
    rows, steps, seen = [], [], {"decode": set(), "size": set()}
    with Pool(processes) as pool:
        for out, more, part in pool.imap_unordered(run_part, parts, chunksize=1):
            rows += out
            steps += more
            for k in seen:
                seen[k] |= part[k]
    return [line for _, line in sorted(rows)], sorted(steps), seen


def pack(steps):
    """Rooms that stop with the same counter form one line: `first..last`, status, room left as last seen."""
    out, prev = [], None
    for i, room, status, left in steps:
        spent = room - left
        if prev and prev[0] == i and prev[2] == room - 1 and prev[3] == status and prev[4] == spent:
            prev[2] = room
        else:
            if prev:
                out.append(prev)
            prev = [i, room, room, status, spent]
    out.append(prev)
    return ["%d\t%d..%d\t%s\t%d" % tuple(p) for p in out]


# One-byte edits of the size pass: (address, from, to, label, kinds of rows to rerun). Each must change rows.
MUTANTS = (
    (0x5B56A28, 0x20, 0x08, "payload length read from the weak count", ("payload",)),
    (0x5B569DF, 0x80, 0x78, "payload pointer word", ("shape",)),
    (0x5966E6B, 0x14, 0x13, "address 20 -> 19 bytes", ("shape",)),
    (0x5966E98, 0x05, 0x04, "hash loop shift", ("shape",)),
    (0x4ECAB14, 0xC5, 0xC6, "days from year 1 to 1970", ("time",)),
    (0x4ECAB1E, 0x80, 0x81, "seconds per day 86400 -> 86401", ("time",)),
    (0x4ECAAAF, 0x7F, 0x7E, "year above 0 (jg -> jle)", ("time",)),
    (0x4ECAB44, 0xD0, 0xD1, "zigzag select", ("time",)),
    (0x5966787, 0x20, 0x28, "first QC word", ("widths",)),
    (0x5966834, 0x08, 0x10, "tree root word", ("qc_votes",)),
    (0x4DE6649, 0x71, 0x70, "timeout votes: ring and tree swapped", ("tc_votes",)),
    (0x582744B, 0x43, 0x42, "QC ring: head wrap", ("wrapped",)),
    (0x5827D7D + 3, 0x18, 0x20, "timeout vote word", ("tc_votes",)),
    (0x542CBD7, 0x08, 0x10, "timeout vote signature limbs", ("tc_votes",)),
    (0x5968191, 0xC0, 0xC8, "recovery byte counted down", ("shape",)),
    (0x4E05966, 0xC1, 0xC9, "absent optional QC counted down", ("shape",)),
)


def run_mutant(args):
    index, reference, steps = args
    va, original, replacement, label, kinds = MUTANTS[index]
    img = X.load_image()
    patches = {va: replacement}
    plain = Harness(img, patches)
    changed = total = 0
    jobs = cases()
    sweep = frozenset(swept(jobs))
    for i, job in enumerate(jobs):
        if job[0] not in kinds:
            continue
        try:
            h, status, line = run_job(img, plain, i, job, patches)
            if line in reference and i in sweep:  # same total: compare where it stops
                size = int(line.rsplit("\t", 1)[1])
                if any((i, room, *h.room(room)) not in steps for room in range(0, size + 1)):
                    line = "steps"
        except (*ERRORS, KM.NoReturn) as exc:
            line = "halt %s" % exc
        total += 1
        changed += line not in reference
    return {"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement, "label": label,
            "changed_rows": changed, "rows": total}


def check_bindings(img):
    extents = BH.check_bindings(img)
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    for start in (*DECODE, *SIZE, *DISCOVERED):
        extents[start] = img.exact_fde(start)[1]
    for va, original, _, label, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is %#x, not %#x (%s)" % (va, img.blob[img.offset(va)], original, label))
    return extents


def coverage(img, extents, seen):
    out = {}
    for phase, names in (("decode", DECODE), ("size", SIZE)):
        for start, name in names.items():
            starts = [r.va for r in X.decode_range(img, start, extents[start])]
            missed = [va for va in starts if va not in seen[phase]]
            if len(missed) == len(starts):
                raise X.EvidenceError("%#x never ran" % start)
            out["%#x" % start] = {"phase": phase, "role": name, "end": "%#x" % extents[start], "instructions": len(starts),
                                  "interpreted": len(starts) - len(missed), "not_run": ["%#x" % va for va in missed]}
    return out


def main():
    from multiprocessing import Pool
    img = X.load_image()
    extents = check_bindings(img)
    lines, steps, seen = generate()
    text = "\n".join([HEADER, *share_inputs(lines)]) + "\n"
    packed = "\n".join([STEP_HEADER, *pack(steps)]) + "\n"
    sizes = {int(f[0]): int(f[11]) for f in (line.split("\t") for line in lines) if f[11] != "-"}
    for i, room, status, left in steps:
        if (status == "ok") != (room >= sizes[i]) or (status == "ok" and left != room - sizes[i]):
            raise X.EvidenceError("case %d with room %d: %s, %d left" % (i, room, status, left))
    with Pool(4) as pool:
        controls = pool.map(run_mutant, [(i, frozenset(lines), frozenset(steps)) for i in range(len(MUTANTS))], chunksize=1)
    if missed := [row for row in controls if not row["changed_rows"]]:
        raise X.EvidenceError("mutants not detected: %s" % missed)
    outcomes, kinds = {}, {}
    for line in lines:
        f = line.split("\t")
        key = f[7].split("(")[0] if f[6] == "err" else f[6]
        outcomes[key] = outcomes.get(key, 0) + 1
        kinds[f[1]] = kinds.get(f[1], 0) + 1
    summary = {
        "target_sha256": X.SHA256, "rows": len(lines), "outcomes": outcomes, "rows_by_kind": kinds,
        "sized_rows": len(sizes), "overflow_runs": len(steps), "overflow_cases": len({s[0] for s in steps}),
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "overflow_sha256": hashlib.sha256(packed.encode()).hexdigest(),
        "coverage": coverage(img, extents, seen), "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        ROWS.write_text(text)
        STEPS.write_text(packed)
        SUMMARY.write_text(blob)
        print("WROTE")
    elif ROWS.read_text() != text or STEPS.read_text() != packed or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv, overflow.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows, %d sized, %d counter-overflow runs over %d values; outcomes %s; %d of %d target mutants detected"
          % (len(lines), len(sizes), len(steps), summary["overflow_cases"], outcomes, len(controls), len(MUTANTS)))
    return 0


def share_inputs(lines):
    """Write an input that is a prefix of the last one written in full as ^N, its first N bytes."""
    out, last = [], None
    for line in lines:
        case, kind, raw, rest = line.split("\t", 3)
        if last is not None and raw != "-" and len(raw) > 8 and last.startswith(raw):
            raw = "^%d" % (len(raw) // 2)
        elif raw != "-":
            last = raw
        out.append("\t".join((case, kind, raw, rest)))
    return out


def discover(img):
    """Development aid: add every unmodelled call target and GOT slot until all rows run."""
    global DISCOVERED
    rel = img.relative()
    for i, job in enumerate(cases()):
        if job[0] in ("cut", "limit") and i % 40:
            continue
        while True:
            try:
                h, status, line = run_job(img, Harness(img), i, job)
                if i % 60 == 0:
                    print(line[:60], "...", line[-260:], flush=True)
                break
            except X.Halt as exc:
                hit = re.search(r"unmodelled call to (0x[0-9a-f]+)", str(exc))
                ind = re.search(r"unmodelled indirect call at (0x[0-9a-f]+)", str(exc))
                if not hit and not ind:
                    print("case", i, job[0], job[2:5])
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
                    else:
                        new = exc.regs[(code[2] & 7) + 8 if code[:2] == b"\x41\xff" else code[1] & 7]
                if new in DISCOVERED:
                    raise
                DISCOVERED += (new,)
                print("added %#x" % new, flush=True)


if __name__ == "__main__":
    if "--discover" in sys.argv:
        discover(X.load_image())
        print("RELATIVE", {hex(k): hex(v) for k, v in RELATIVE.items()})
        print("DISCOVERED", [hex(a) for a in DISCOVERED])
        raise SystemExit(0)
    raise SystemExit(main())
