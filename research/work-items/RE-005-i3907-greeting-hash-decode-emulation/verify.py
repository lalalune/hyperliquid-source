#!/usr/bin/env python3
"""RE-005 #3907: both #115 GreetingHash decoders run end to end on the Maps variant.

  greet_a  0x2ce1dc0  tag 1 -> 0x27392f0 (first hash, two signature maps) -> 32-byte last hash
  greet_b  0x582b520  tag 1 -> 0x5ad0aa0 (first hash, two signature maps) -> 32-byte last hash

Each copy reads a u32 variant tag, a 32-byte hash, two maps of `([u8; 20], signature)` rows (each a
vector that is sorted, deduplicated, then kept as a ring or built into a B-tree) and a second 32-byte
hash. Everything from the tag reader to the tree builders and the drop of a finished map on a later
error runs here as target code. Only library calls are recorded test doubles: malloc, realloc, sized
dealloc, memcpy, memmove, memcmp, the allocation-error handlers and the core panic entries. Each row
records the result (both containers with the input rows that survive, in iteration order, and both
hashes), or the error, the cursor, the stored budget and every allocator call in order. The ELF is
read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-greeting-hash-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-greeting-hash-decode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"
M = (1 << 64) - 1
DISCOVER = os.environ.get("DISCOVER") == "1"

DECODERS = {"greet_a": 0x2CE1DC0, "greet_b": 0x582B520}
# B-tree node layout of BTreeMap<[u8; 20], 72-byte signature> (checked on every node of every tree row).
NODE = {"leaf": 0x400, "internal": 0x460, "parent": 0, "vals": 8, "keys": 0x320, "pidx": 0x3FC, "len": 0x3FE,
        "edges": 0x400, "slot": 96, "value": 72, "vcmp": 65}
# Every function interpreted as target code; each must be an FDE start (extents are checked and recorded).
REAL = (
    # shared readers
    0x2CD7830, 0x2CD7AC0, 0x2CD7D20, 0x2CD7D90, 0x5822490, 0x58225C0, 0x5822700,
    # greet_a: decoder, tag and hash readers, variant body, first map (vector, row, From with its dedup,
    # sorts, ring shrink and tree collector), second map 0x2dd25f0 with its own chain, drops
    0x2CE1DC0, 0x2CD79C0, 0x2CD7CA0, 0x27392F0, 0x232C5F0, 0x24E80F0, 0x2DAFD30, 0x2318520, 0x26C75F0,
    0x24D0960, 0x23ABF60, 0x2DD25F0, 0x232BE90, 0x2455370, 0x23B6CC0, 0x22C8F60, 0x1CE3230, 0x2478910,
    0x2448AA0, 0x2CABDF0,
    # greet_b: decoder, tag and hash readers, variant body, first map (vector 0x5825bb0, From 0x4dc0330),
    # second map 0x4de6040 (vector 0x5826110), shared row 0x542bfd0, their dedup, sorts, shrink,
    # collectors and bulk push, drops
    0x582B520, 0x5821150, 0x5821430, 0x5AD0AA0, 0x5825BB0, 0x542BFD0, 0x581FEC0, 0x5821540, 0x5821250,
    0x4DC0330, 0x5B2D7C0, 0x53E6AA0, 0x5801CA0, 0x5166D60, 0x4DE6040, 0x5826110, 0x51599D0, 0x5AD68F0,
    0x4CC7770, 0x51DDA90, 0x57E5B20,
    # long sorts reached through the GOT and their helpers (both copies), the collectors' long sorts
    0x4F3B0F0, 0x4F3B530, 0x4F50B70, 0x4F52F10, 0x4EBECA0, 0x4E62F90, 0x53FE830, 0x3EA83E0, 0x4E9AD30,
    0x36F7CD0, 0x36FB2D0, 0x3E026B0,
)
# GOT slots (R_X86_64_RELATIVE) the run goes through; checked against .rela.dyn.
RELATIVE = {
    0x64E6C38: 0x58225C0, 0x64E7F70: 0x5822490, 0x64E7F78: 0x5822700,
    0x64E8640: 0x4F3B0F0, 0x64E8668: 0x4F3B530,  # long sorts of the first and second maps (both copies)
    0x64E58D0: 0x36F7CD0, 0x64E5578: 0x36FB2D0,  # long sorts inside the tree collectors
    0x64EB950: 0x4EBECA0, 0x64EB6A0: 0x4E9AD30,
    0x64DF480: 0x6355830,  # malloc(size)
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF588: 0x635A7A0,  # realloc(ptr, size)
    0x64DF580: 0x635A790,  # aligned realloc (never reached: align 8)
    0x64DF590: 0x63577F0,  # aligned alloc (never reached: align 8)
    0x64DF498: 0x141E264,  # RawVec allocation error handler (align, size; does not return)
    0x64DF490: 0x141E251,  # allocation error handler used for tree nodes (align, size; does not return)
    0x64DF848: 0x1681E40, 0x64DF830: 0x1680C10, 0x64DF730: 0x1680E60, 0x64DF570: 0x16817E0,
    0x64DF6B8: 0x1680E80, 0x64DFB58: 0x1686060,  # core panic entries
}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DFB50: "memcmp"}
MALLOC, DEALLOC, REALLOC, AREALLOC, AALLOC = 0x6355830, 0x635DE30, 0x635A7A0, 0x635A790, 0x63577F0
HANDLE, HANDLE_BOX = 0x141E264, 0x141E251
PANICS = (0x1681E40, 0x1680C10, 0x1680E60, 0x16817E0, 0x1680E80, 0x1686060)
FAKE = {"memcpy": 0xF0001000, "memmove": 0xF0001010, "memcmp": 0xF0001020}
NICHE = 1 << 63
DEC = X.HEAP_BASE + 0x200
OUTV = X.HEAP_BASE + 0x100
INPUT = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x40000
STEP_LIMIT = 40_000_000
SEEN = set()
FOUND = set()
SLOTS = set()


class NoReturn(Exception):
    pass


class Touched(dict):
    """Discovery only: records which relocated slots the run reads."""
    def __contains__(self, slot):
        hit = dict.__contains__(self, slot)
        if hit:
            SLOTS.add(slot)
        return hit


class Everything(frozenset):
    """Discovery only: every non-hooked call target is target code; the targets are collected."""
    def __new__(cls, hooks):
        obj = super().__new__(cls)
        obj.hooks = hooks
        return obj

    def __contains__(self, target):
        if target in self.hooks or target >= 0xF0000000:
            return False
        FOUND.add(target)
        return True


class Harness:
    def __init__(self, img, patches=None, refuse=None):
        self.m = X.Machine(img, patches)
        self.m.real = frozenset(REAL)
        self.m.step_limit = STEP_LIMIT
        self.refuse = refuse  # refuse the n-th allocation (1-based), "leafN" (the N-th tree leaf), or None
        if DISCOVER:
            self.m.memory.statics = Touched(img.relative())
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        for slot, name in IMPORTS.items():
            self.m.memory.statics[slot] = FAKE[name]
        hooks = {MALLOC: self.malloc, DEALLOC: self.dealloc, REALLOC: self.realloc, AREALLOC: self.never,
                 AALLOC: self.never, HANDLE: self.handle_error, HANDLE_BOX: self.handle_alloc_error,
                 FAKE["memcpy"]: self.memcpy, FAKE["memmove"]: self.memcpy, FAKE["memcmp"]: self.memcmp}
        for target in PANICS:
            hooks[target] = self.panic
        self.m.slots.update(hooks)
        if DISCOVER:
            self.m.real = Everything(hooks)

    # allocator doubles -------------------------------------------------------------------------------
    def alloc(self, size):
        self.count += 1
        if size == NODE["leaf"]:
            self.leaves += 1
        if self.refuse == self.count or (self.refuse == "leaf%d" % self.leaves and size == NODE["leaf"]):
            self.refuse = None
            return 0
        ptr = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        if self.bump > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("test arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def malloc(self, m):
        size = m.regs[X.RDI]
        self.events.append("malloc(%d)" % size)
        m.regs[X.RAX] = self.alloc(size)

    def realloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        old = self.sizes.get(ptr)
        if old is None:
            raise X.Halt("realloc of an unknown pointer")
        self.events.append("realloc(%d->%d)" % (old, size))
        new = self.alloc(size)
        if new:
            m.memory.copy(new, ptr, min(old, size))
            del self.sizes[ptr]
        m.regs[X.RAX] = new

    def dealloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        if self.sizes.pop(ptr, None) != size:
            raise X.Halt("dealloc size differs from the allocation")
        self.events.append("dealloc(%d)" % size)

    def never(self, m):
        raise X.Halt("aligned allocation path reached")

    def handle_error(self, m):
        self.events.append("handle_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_error")

    def handle_alloc_error(self, m):
        self.events.append("handle_alloc_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_alloc_error")

    def panic(self, m):
        self.events.append("panic")
        raise NoReturn("panic")

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[X.RAX] = dst

    def memcmp(self, m):
        a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
        b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
        diff = next((x - y for x, y in zip(a, b) if x != y), 0)
        m.regs[X.RAX] = diff & M

    # run ---------------------------------------------------------------------------------------------
    def run(self, name, raw, limit, rows):
        m = self.m
        m.memory.reset(0x8000)
        self.events, self.sizes, self.count, self.leaves, self.bump = [], {}, 0, 0, ARENA
        m.memory.put_bytes(OUTV, b"\x5a" * 128)
        if raw:
            m.memory.put_bytes(INPUT, raw)
        m.memory.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), 0))
        try:
            try:
                m.run(DECODERS[name], {X.RDI: OUTV, X.RSI: DEC})
            finally:
                SEEN.update(m.seen)
            status, output = self.result(rows)
        except NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(DEC, 40))
        consumed = len(raw) - left
        if ptr != INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, consumed, read, ";".join(self.events) or "-"

    def which(self, key, value, rows):
        """Index of the input row with this exact key and value bytes."""
        hits = [i for i, (k, v) in enumerate(rows) if k == key and v == value]
        if len(hits) != 1:
            raise X.Halt("container entry matches %d input rows" % len(hits))
        return hits[0]

    def describe(self, at, rows):
        """One 32-byte map: a ring (cap, ptr, head, len) or, with cap == NICHE, a tree (root, height, len)."""
        mem = self.m.memory
        a, b, c, d = struct.unpack("<4Q", mem.bytes_at(at, 32))
        slot, vsize, vcmp = NODE["slot"], NODE["value"], NODE["vcmp"]
        if a != NICHE:
            cap, ptr, head, length = a, b, c, d
            if self.sizes.get(ptr, 0 if cap == 0 else None) != cap * slot and not (cap == 0 and ptr == 8):
                raise X.Halt("ring capacity and allocation disagree")
            out = []
            for i in range(length):
                p = ptr + ((head + i) % cap) * slot
                out.append(self.which(mem.bytes_at(p, 20), mem.bytes_at(p + 0x18, vcmp), rows))
            return "ring cap=%d head=%d len=%d|%s" % (cap, head, length, ",".join(map(str, out)) or "-")
        root, height, length = b, c, d
        entries, nodes = [], {"leaf": 0, "internal": 0}

        def walk(node, level, parent, index):
            if mem.read(node + NODE["parent"], 8) != parent:
                raise X.Halt("parent pointer")
            if parent and mem.read(node + NODE["pidx"], 2) != index:
                raise X.Halt("parent index")
            n = mem.read(node + NODE["len"], 2)
            if not 1 <= n <= 11:
                raise X.Halt("node length %d" % n)
            size = NODE["leaf"] if level == 0 else NODE["internal"]
            if self.sizes.get(node) != size:
                raise X.Halt("node allocation size")
            nodes["leaf" if level == 0 else "internal"] += 1
            for i in range(n + 1):
                if level:
                    walk(mem.read(node + NODE["edges"] + 8 * i, 8), level - 1, node, i)
                if i < n:
                    key = mem.bytes_at(node + NODE["keys"] + 20 * i, 20)
                    value = mem.bytes_at(node + NODE["vals"] + vsize * i, vcmp)
                    entries.append(self.which(key, value, rows))
        walk(root, height, 0, 0)
        if len(entries) != length:
            raise X.Halt("tree length")
        return "tree height=%d len=%d leaves=%d internal=%d|%s" % (
            height, length, nodes["leaf"], nodes["internal"], ",".join(map(str, entries)))

    def result(self, rows):
        mem = self.m.memory
        res = mem.bytes_at(OUTV, 128)
        tag = struct.unpack_from("<Q", res, 0)[0]
        if tag == NICHE + 4:
            return "err", self.error_text(res, 8)
        if tag in (NICHE + 1, NICHE + 3):
            raise X.Halt("variant %#x is not the maps variant" % tag)
        left = self.describe(OUTV, rows)
        right = self.describe(OUTV + 0x20, rows)
        live = ",".join(map(str, sorted(self.sizes.values()))) or "-"
        return "ok", "first=%s left=%s right=%s last=%s live=%s" % (
            res[0x40:0x60].hex(), left, right, res[0x60:0x80].hex(), live)

    def error_text(self, res, base):
        tag = res[base]
        if tag == 0:
            return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, base + 8)[0]
        if tag == 2:
            return "LimitExceeded"
        if tag == 3:
            return "InvalidIntegerType(%d,%d)" % (res[base + 1], res[base + 2])
        if tag == 5:
            found = struct.unpack_from("<I", res, base + 4)[0]
            name_ptr, name_len, allowed = struct.unpack_from("<QQQ", res, base + 8)
            name = self.m.memory.bytes_at(name_ptr, name_len).decode()
            # AllowedEnumVariants: a null slice pointer is the niche of Range { min, max } (u32 at +8, +12).
            ptr, lo, hi = struct.unpack("<QII", self.m.memory.bytes_at(allowed, 16))
            if ptr != 0:
                raise X.Halt("allowed variants are a list, not a range")
            return "UnexpectedVariant(%s,%d,%d..=%d)" % (name, found, lo, hi)
        raise X.Halt("unexpected error tag %d" % tag)


# inputs --------------------------------------------------------------------------------------------------
def varint(n):
    if n < 0xFB:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfb" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfc" + struct.pack("<I", n)
    return b"\xfd" + struct.pack("<Q", n)


def key_of(kid):
    key = bytearray([0x42] * 20)
    key[19] = kid
    return bytes(key)


def row(kid, idx):
    """Wire bytes of one row and its in-memory (key, value) form; the value encodes the row index."""
    key = key_of(kid)
    limbs = [idx & 0xFF, 0xFA, idx * 3 & 0xFF, 1, 0, 0x77, idx >> 8, 0xF0]
    v = 0x1B + (idx & 0x3F)
    wire = key + b"".join(varint(x) for x in limbs) + bytes([v])
    return wire, (key, struct.pack("<8Q", *limbs) + bytes([v]))


FIRST = bytes(range(0x10, 0x30))
LAST = bytes(range(0xA0, 0xC0))


def build(left, right, tag=b"\x01"):
    """Variant 1 wire bytes. Rows are numbered across both maps (left first), so every row is distinct."""
    wire, rows = [tag, FIRST], []
    for kids in (left, right):
        wire.append(varint(len(kids)))
        for kid in kids:
            w, r = row(kid, len(rows))
            wire.append(w)
            rows.append(r)
    wire.append(LAST)
    return b"".join(wire), rows


class Lcg:
    def __init__(self, seed):
        self.s = seed

    def next(self, bound):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & M
        return (self.s >> 33) % bound


def dup(n, pool, seed):
    g = Lcg(n * 131 + pool * 7 + seed)
    kids = list(range(pool)) + [g.next(pool) for _ in range(n - pool)]
    for i in range(n - 1, 0, -1):
        j = g.next(i + 1)
        kids[i], kids[j] = kids[j], kids[i]
    return kids


def cases():
    out = []
    asc, desc = (lambda n: list(range(n))), (lambda n: list(range(n))[::-1])
    # 1. Both maps across the sort (20/21) and container (64/65) thresholds, with repeated keys.
    for left, right in (([], []), ([0], []), ([], [0]), ([3, 1, 2, 1], [2, 2]), (desc(21), [5, 4]),
                        (asc(64), desc(65)), (desc(65), asc(64)), (dup(70, 64, 1), dup(80, 65, 2)),
                        (desc(130), dup(100, 66, 3)), (asc(5), asc(5)), (dup(140, 70, 4), desc(160))):
        out.append(("maps", build(left, right), None))
    # 2. Tag encodings and values: non-minimal varints of 1, other variants, the 0xfd..0xff markers.
    for tag in (b"\xfb\x01\x00", b"\xfc\x01\x00\x00\x00", b"\x03", b"\xfa", b"\xfb\xff\xff", b"\xfc\xff\xff\xff\xff",
                b"\xfd\x01\x00\x00\x00\x00\x00\x00\x00", b"\xfe", b"\xff"):
        out.append(("tag", build([1, 0], [0], tag), None))
    # 3. Truncation at every byte of a small input (both maps rings), and at the field boundaries of
    #    inputs whose first map, or both maps, are trees (so the finished maps must be dropped).
    raw, rows = build([2, 0, 2], [1, 0])
    for cut in range(len(raw)):
        out.append(("cut", (raw[:cut], rows), None))
    for left, right in ((desc(65), [1, 0]), (desc(65), desc(70)), ([0, 1], desc(66))):
        raw, rows = build(left, right)
        right_at = len(build(left, [])[0]) - 33  # where the second map's length starts
        for cut in (right_at, right_at + 1, right_at + 17, len(raw) - 32, len(raw) - 1):
            out.append(("cut", (raw[:cut], rows), None))
    # 4. Every limit from 0 to one past what the small input needs.
    raw, rows = build([1, 0], [0])
    for limit in range(0, 345):
        out.append(("limit", (raw, rows), limit))
    return out


def refusal_cases():
    """Refuse one allocation: either vector buffer, the ring shrink, or a tree leaf of either map."""
    out = []
    raw, rows = build([1, 0], [0, 0])
    for n in (1, 2, 3):              # left vector, right vector, right ring shrink
        out.append(("refuse%d" % n, (raw, rows), n))
    raw, rows = build(list(range(70))[::-1], list(range(66)))
    out.append(("refuse_leaf1", (raw, rows), "leaf1"))
    out.append(("refuse_leaf7", (raw, rows), "leaf7"))   # the right map's first leaf (the left has 6)
    return out


HEADER = "decoder\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"


def generate(img, patches=None, safe=False):
    plain = Harness(img, patches)
    lines = []
    jobs = [(kind, raw, rows, limit, None) for kind, (raw, rows), limit in cases()]
    jobs += [(kind, raw, rows, None, n) for kind, (raw, rows), n in refusal_cases()]
    for name in [n for n in DECODERS if os.environ.get("ONLY", n) == n]:
        for kind, raw, rows, limit, refuse in jobs:
            h = plain if refuse is None else Harness(img, patches, refuse)
            try:
                status, output, consumed, read, calls = h.run(name, raw, limit, rows)
                lines.append("\t".join((name, kind, raw.hex() or "-", "-" if limit is None else str(limit),
                                        "-" if refuse is None else str(refuse), status, output, str(consumed),
                                        str(read), calls)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s\t%s" % (name, exc))
    return lines


MUTANTS = (
    (0x2DAFD71, 0x40, 0x3F, "greet_a first map 0x2dafd30: ring/tree split after 64 rows -> after 63"),
    (0x4DC0371, 0x40, 0x3F, "greet_b first map 0x4dc0330: ring/tree split after 64 rows -> after 63"),
    (0x4DE60C1, 0x40, 0x41, "greet_b second map 0x4de6040: ring/tree split after 64 rows -> after 65"),
    (0x5B2D80E, 0xFF, 0xFE, "greet_b dedup 0x5b2d7c0: first-pass equality mask 0xffff -> 0xfffe (never equal)"),
    (0x53E6B5A, 0x14, 0x13, "greet_b insertion sort 0x53e6aa0: memcmp length 20 -> 19"),
    (0x2CE1E3B, 0x02, 0x03, "greet_a: tag 3 taken as the third variant"),
    (0x582B562, 0x01, 0x00, "greet_b: tag 1 no longer selects the maps variant"),
)


def check_bindings(img):
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    names = {}
    for slot, kind, _, sym in img.relocations():
        if slot in IMPORTS:
            names[slot] = (kind, sym)
    if set(names) != set(IMPORTS) or any(k != 6 for k, _ in names.values()):
        raise X.EvidenceError("import slots are not GLOB_DAT")
    extents = {start: img.exact_fde(start)[1] for start in REAL}
    for va, original, _, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
    return extents


def coverage(img, seen, extents):
    out = {}
    for start, end in sorted(extents.items()):
        starts = [r.va for r in X.decode_range(img, start, end)]
        hit = sum(1 for va in starts if va in seen)
        out["%#x" % start] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts), "interpreted": hit}
    return out


def main():
    img = X.load_image()
    extents = {} if DISCOVER else check_bindings(img)
    lines = generate(img)
    if DISCOVER:
        print("REAL", " ".join("%#x" % t for t in sorted(FOUND)))
        rel = img.relative()
        print("SLOTS", " ".join("%#x:%#x" % (s, rel[s]) for s in sorted(SLOTS) if s not in IMPORTS))
        print(len(lines), "rows")
        (HERE / "work.tsv").write_text("\n".join([HEADER, *lines]) + "\n")
        return 0
    seen = frozenset(SEEN)
    text = "\n".join([HEADER, *lines]) + "\n"
    # The two copies must agree on every row (all columns after the decoder name).
    per = {name: [line.split("\t", 1)[1] for line in lines if line.startswith(name + "\t")] for name in DECODERS}
    if per["greet_a"] != per["greet_b"]:
        raise X.EvidenceError("the two decoder copies disagree")
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        changed = sum(1 for line in generate(img, {va: replacement}, safe=True) if line not in reference)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = f[6].split(" ")[0].split("=")[0] if f[5] == "ok" else f[6].split("(")[0]
        counts.setdefault(f[0], {}).setdefault("%s:%s" % (f[5], key), 0)
        counts[f[0]]["%s:%s" % (f[5], key)] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "copies_agree_rows": len(per["greet_a"]),
        "outcomes": counts,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(img, seen, extents),
        "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(lines))
        return 0
    if OUT.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from the 2 #115 GreetingHash decoders run end to end (copies agree on %d of %d); "
          "%d target mutants detected" % (len(lines), len(per["greet_a"]), len(per["greet_a"]), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
