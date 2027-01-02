#!/usr/bin/env python3
"""RE-005 #3907: the two #115 keyed-map decoders run end to end from wire bytes.

  sig_map  0x2dd25f0..0x2dd27b5  vector 0x232be90 + element 0x2455370 (([u8; 20], signature), 96-byte rows)
  u64_map  0x2dd27c0..0x2dd297d  vector 0x232d520 + element 0x29356c0 (([u8; 20], u64), 32-byte rows)

Each decoder reads a vector, sorts it (insertion sort for 2..20 rows, the slot sort above 20), removes
equal keys in place, then keeps the rows as a ring buffer (64 rows or fewer) or builds a B-tree. All of
that runs here as target code: the vector and element readers, both sorts and their merge and partition
helpers, the deduplication, the ring shrink and the tree collector with its own sort and bulk push.
Only library calls are recorded test doubles: malloc, realloc, sized dealloc, memcpy, memmove, memcmp,
the two allocation-error handlers and the core panic entries. Each row records the result (the
container, its shape and which input rows survive, in iteration order), the cursor, the stored budget
and the allocator calls in order. The ELF is read as data after its SHA-256 check (tools/x86_115.py)
and never executed.

    python3 research/work-items/RE-005-i3907-keyed-map-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-keyed-map-decode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import json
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

# Node layout: parent pointer at 0, values at 8, keys, parent_idx and len (u16), then the edges of an internal node.
MAPS = {
    "sig_map": {"body": (0x2DD25F0, 0x2DD27B5), "vector": 0x232BE90, "element": 0x2455370, "slot": 96,
                "value": 72, "vcmp": 65, "leaf": 0x400, "internal": 0x460, "parent": 0, "vals": 8, "keys": 0x320,
                "pidx": 0x3FC, "len": 0x3FE, "edges": 0x400},
    "u64_map": {"body": (0x2DD27C0, 0x2DD297D), "vector": 0x232D520, "element": 0x29356C0, "slot": 32,
                "value": 8, "vcmp": 8, "leaf": 0x140, "internal": 0x1A0, "parent": 0, "vals": 8, "keys": 0x60,
                "pidx": 0x13C, "len": 0x13E, "edges": 0x140},
}
# Every function interpreted as target code; each must be an FDE start (extents are checked and recorded).
REAL = (
    # shared readers
    0x2CD7D20, 0x2CD7AC0, 0x2CD7830, 0x2CD7D90, 0x58225C0, 0x5822700,
    # sig_map: map, vector, element, short and long sort (with merge, partition and small-sort helpers),
    # dedup, ring shrink, tree collector (in-place collect, its own long sort, bulk push)
    0x2DD25F0, 0x232BE90, 0x2455370, 0x26C75F0, 0x4F3B530, 0x4F52F10, 0x4EBECA0, 0x4E62F90, 0x53FE830,
    0x2318520, 0x24D0960, 0x23B6CC0, 0x22C8F60, 0x231E050, 0x231DC90, 0x36F7CD0, 0x3E026B0, 0x42467B0,
    0x435A190, 0x43798C0, 0x1CE3230,
    # u64_map, same roles
    0x2DD27C0, 0x232D520, 0x29356C0, 0x26C6EF0, 0x4F383E0, 0x4FA00E0, 0x4E7DCE0, 0x4E62730, 0x53F6C70,
    0x2318720, 0x24CE380, 0x239F350, 0x22C1710, 0x4F45180, 0x4F673A0, 0x4E9A0E0, 0x1CF3E00,
)
# GOT slots (R_X86_64_RELATIVE) the run goes through; checked against .rela.dyn.
RELATIVE = {
    0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F78: 0x5822700,
    0x64E8668: 0x4F3B530, 0x64E8670: 0x4F383E0,  # long sorts of the two maps
    0x64E58D0: 0x36F7CD0, 0x64E5180: 0x4F45180,  # long sorts inside the two tree collectors
    0x64EB950: 0x4EBECA0, 0x64E9950: 0x42467B0, 0x64EB498: 0x4E7DCE0, 0x64EB690: 0x4E9A0E0,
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
GROW = {0x64E4FD8: "sig_map", 0x64E5018: "u64_map"}  # RawVec grow_one, past the preallocation bound
MALLOC, DEALLOC, REALLOC, AREALLOC, AALLOC = 0x6355830, 0x635DE30, 0x635A7A0, 0x635A790, 0x63577F0
HANDLE, HANDLE_BOX = 0x141E264, 0x141E251
PANICS = (0x1681E40, 0x1680C10, 0x1680E60, 0x16817E0, 0x1680E80, 0x1686060)
FAKE = {"memcpy": 0xF0001000, "memmove": 0xF0001010, "memcmp": 0xF0001020}
TAG_OK = 0x12
NICHE = 1 << 63
DEC = X.HEAP_BASE + 0x200
OUTV = X.HEAP_BASE + 0x100
INPUT = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x40000
STEP_LIMIT = 20_000_000
SEEN = set()


class NoReturn(Exception):
    pass


class Harness:
    def __init__(self, img, patches=None, refuse=None):
        self.m = X.Machine(img, patches)
        self.m.real = frozenset(REAL)
        self.m.step_limit = STEP_LIMIT
        self.refuse = refuse  # refuse the n-th allocation (1-based), "leaf" (the first tree leaf), or None
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        for slot, name in IMPORTS.items():
            self.m.memory.statics[slot] = FAKE[name]
        for i, slot in enumerate(GROW):
            self.m.memory.statics[slot] = 0xF0000300 + i * 0x10
        hooks = {MALLOC: self.malloc, DEALLOC: self.dealloc, REALLOC: self.realloc, AREALLOC: self.never,
                 AALLOC: self.never, HANDLE: self.handle_error, HANDLE_BOX: self.handle_alloc_error,
                 FAKE["memcpy"]: self.memcpy, FAKE["memmove"]: self.memcpy, FAKE["memcmp"]: self.memcmp,
                 0xF0000300: self.grow_one, 0xF0000310: self.grow_one}
        for target in PANICS:
            hooks[target] = self.panic
        self.m.slots.update(hooks)

    # allocator doubles -------------------------------------------------------------------------------
    def alloc(self, size):
        self.count += 1
        if self.refuse == self.count or (self.refuse == "leaf" and size == self.leaf and not self.refused):
            self.refused = True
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

    def grow_one(self, m):
        raise X.Halt("grow_one reached")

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
        spec = MAPS[name]
        m = self.m
        m.memory.reset(0x8000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, ARENA
        self.leaf, self.refused = spec["leaf"], False
        m.memory.put_bytes(OUTV, b"\x5a" * 48)
        if raw:
            m.memory.put_bytes(INPUT, raw)
        m.memory.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), 0))
        try:
            try:
                m.run(spec["body"][0], {X.RDI: OUTV, X.RSI: DEC})
            finally:
                SEEN.update(m.seen)
            status, output = self.result(spec, rows)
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

    def result(self, spec, rows):
        mem = self.m.memory
        res = mem.bytes_at(OUTV, 48)
        tag = struct.unpack_from("<Q", res, 0)[0]
        if tag == 1:
            return "err", error_text(res, 8)
        if tag != 0:
            raise X.Halt("result tag %#x" % tag)
        a, b, c, d = struct.unpack_from("<4Q", res, 8)
        slot, vsize, vcmp = spec["slot"], spec["value"], spec["vcmp"]
        if a != NICHE:
            cap, ptr, head, length = a, b, c, d
            if self.sizes.get(ptr, 0 if cap == 0 else None) != cap * slot and not (cap == 0 and ptr == 8):
                raise X.Halt("ring capacity and allocation disagree")
            out = []
            for i in range(length):
                at = ptr + ((head + i) % cap) * slot
                out.append(self.which(mem.bytes_at(at, 20), mem.bytes_at(at + 0x18, vcmp), rows))
            live = sorted(self.sizes.values())
            return "ok", "ring cap=%d head=%d len=%d live=%s|%s" % (
                cap, head, length, ",".join(map(str, live)) or "-", ",".join(map(str, out)) or "-")
        root, height, length = b, c, d
        entries, nodes = [], {"leaf": 0, "internal": 0}

        def walk(node, level, parent, index):
            if mem.read(node + spec["parent"], 8) != parent:
                raise X.Halt("parent pointer")
            if parent and mem.read(node + spec["pidx"], 2) != index:
                raise X.Halt("parent index")
            n = mem.read(node + spec["len"], 2)
            if not 1 <= n <= 11:
                raise X.Halt("node length %d" % n)
            size = spec["leaf"] if level == 0 else spec["internal"]
            if self.sizes.get(node) != size:
                raise X.Halt("node allocation size")
            nodes["leaf" if level == 0 else "internal"] += 1
            for i in range(n + 1):
                if level:
                    walk(mem.read(node + spec["edges"] + 8 * i, 8), level - 1, node, i)
                if i < n:
                    key = mem.bytes_at(node + spec["keys"] + 20 * i, 20)
                    value = mem.bytes_at(node + spec["vals"] + vsize * i, vcmp)
                    entries.append(self.which(key, value, rows))
        walk(root, height, 0, 0)
        if len(entries) != length:
            raise X.Halt("tree length")
        live = sorted(self.sizes.values())
        return "ok", "tree height=%d len=%d leaves=%d internal=%d live=%s|%s" % (
            height, length, nodes["leaf"], nodes["internal"], ",".join(map(str, live)), ",".join(map(str, entries)))


def error_text(res, base):
    tag = res[base]
    if tag == 0:
        return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, base + 8)[0]
    if tag == 2:
        return "LimitExceeded"
    if tag == 3:
        return "InvalidIntegerType(%d,%d)" % (res[base + 1], res[base + 2])
    raise X.Halt("unexpected error tag %d" % tag)


# inputs --------------------------------------------------------------------------------------------------
def varint(n):
    if not 0 <= n <= (1 << 64) - 1:
        raise ValueError('varint out of u64 range: %r' % (n,))
    if n < 0xFB:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfb" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfc" + struct.pack("<I", n)
    return b"\xfd" + struct.pack("<Q", n)


def key_of(kid, pos):
    """A 20-byte key; `kid` decides its order. `pos` places the distinguishing byte (0, 15, 16 or 19)."""
    key = bytearray([0x42] * 20)
    key[pos] = kid
    if pos != 19:
        key[19] = 0x99
    return bytes(key)


def row(name, kid, idx, pos):
    """Wire bytes of one row and its in-memory (key, value) form; the value encodes the row index."""
    key = key_of(kid, pos)
    if name == "u64_map":
        value = 0x1000 + idx
        return key + varint(value), (key, struct.pack("<Q", value))
    limbs = [idx, 0xFA, idx * 3 & 0xFF, 1, 0, 0x77, idx >> 8, 0xF0]
    v = 0x1B + (idx & 0x3F)
    wire = key + b"".join(varint(x) for x in limbs) + bytes([v])
    return wire, (key, struct.pack("<8Q", *limbs) + bytes([v]))  # 65 bytes; the 7 padding bytes are not compared


class Lcg:
    def __init__(self, seed):
        self.s = seed

    def next(self, bound):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & M
        return (self.s >> 33) % bound


def build(name, kids, pos=19):
    wire, rows = [], []
    for idx, kid in enumerate(kids):
        w, r = row(name, kid, idx, pos)
        wire.append(w)
        rows.append(r)
    return varint(len(kids)) + b"".join(wire), rows


def cases(name):
    out = []
    # 1. Distinct keys, ascending and descending, across the sort and container thresholds.
    for n in (0, 1, 2, 3, 19, 20, 21, 22, 40, 63, 64, 65, 66, 100, 130, 160):
        out.append(("asc", build(name, list(range(n))), None))
        if n > 1:
            out.append(("desc", build(name, list(range(n))[::-1]), None))
    # 2. Repeated keys: which occurrence survives, before and after the 20/21 and 64/65 boundaries.
    for n, pool in ((2, 1), (3, 1), (5, 2), (20, 7), (21, 7), (21, 1), (30, 29), (40, 3), (70, 64), (70, 65),
                    (80, 64), (80, 65), (90, 66), (130, 100), (140, 70)):
        for seed in (1, 2):
            g = Lcg(n * 131 + pool * 7 + seed)
            kids = [g.next(pool) for _ in range(n)]
            if pool <= n:  # every key of the pool appears at least once
                kids[:pool] = [kids[i] if False else i for i in range(pool)]
                for i in range(n - 1, 0, -1):
                    j = g.next(i + 1)
                    kids[i], kids[j] = kids[j], kids[i]
            out.append(("dup", build(name, kids), None))
    # 3. Runs of equal keys, and keys that differ only at byte 0, 15 or 16.
    out.append(("runs", build(name, [k // 3 for k in range(66)]), None))
    out.append(("runs", build(name, [k // 2 for k in range(140)][::-1]), None))
    out.append(("alt", build(name, [k % 2 for k in range(25)]), None))
    for pos in (0, 15, 16):
        for n, pool in ((12, 5), (70, 66), (30, 30)):
            g = Lcg(pos * 1000 + n)
            out.append(("pos%d" % pos, build(name, [g.next(pool) for _ in range(n)], pos), None))
    # 4. Decode errors pass through before any sorting: truncation in the last row, an over-limit claim.
    raw, rows = build(name, [3, 1, 2, 1])
    for cut in (1, len(raw) - 1):
        out.append(("cut", (raw[:cut], rows), None))
    slot = MAPS[name]["slot"]
    out.append(("limit", (raw, rows), 8 + 4 * slot - 1))
    out.append(("limit", (raw, rows), 8 + 4 * slot))
    return out


def refusal_cases(name):
    """Refuse one allocation: the vector buffer, the ring shrink, a sort buffer, the tree's first leaf."""
    out = []
    raw, rows = build(name, [5, 4, 4, 1])            # vector malloc, then the ring shrink realloc
    out.append(("refuse1", (raw, rows), 1))
    out.append(("refuse2", (raw, rows), 2))
    raw, rows = build(name, list(range(140))[::-1])  # vector, sort buffers, then the tree's first leaf
    out.append(("refuse2", (raw, rows), 2))
    out.append(("refuse_leaf", (raw, rows), "leaf"))
    return out


HEADER = "map\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"


def generate(img, patches=None, safe=False):
    plain = Harness(img, patches)
    lines = []
    for name in MAPS:
        jobs = [(kind, raw, rows, limit, None) for kind, (raw, rows), limit in cases(name)]
        jobs += [(kind, raw, rows, None, n) for kind, (raw, rows), n in refusal_cases(name)]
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
    (0x2DD2671, 0x40, 0x3F, "sig_map: ring/tree split after 64 rows -> after 63"),
    (0x231856E, 0xFF, 0xFE, "sig_map dedup: first-pass equality mask 0xffff -> 0xfffe (never equal)"),
    (0x26C76AA, 0x14, 0x13, "sig_map insertion sort: memcmp length 20 -> 19"),
    (0x2DD2841, 0x40, 0x41, "u64_map: ring/tree split after 64 rows -> after 65"),
    (0x231877B, 0xFF, 0xFE, "u64_map dedup: first-pass equality mask 0xffff -> 0xfffe (never equal)"),
    (0x26C6F7C, 0x14, 0x13, "u64_map insertion sort: memcmp length 20 -> 19"),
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
    for slot in GROW:
        if slot not in rel:
            raise X.EvidenceError("grow_one slot %#x has no RELATIVE entry" % slot)
    extents = {start: img.exact_fde(start)[1] for start in REAL}
    for va, original, _, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
    # Node sizes and the u16 length fields, as immediates in the two bulk pushes.
    layout = {"sig_map": {0x1CE37D6: b"\xbf\x00\x04\x00\x00", 0x1CE3788: b"\xbf\x60\x04\x00\x00",
                          0x1CE37A6: b"\x66\xc7\x80\xfe\x03\x00\x00\x00\x00",
                          0x1CE37AF: b"\x48\x89\x98\x00\x04\x00\x00"},
              "u64_map": {0x1CF41B9: b"\xbf\x40\x01\x00\x00", 0x1CF4169: b"\xbf\xa0\x01\x00\x00",
                          0x1CF4187: b"\x66\xc7\x80\x3e\x01\x00\x00\x00\x00",
                          0x1CF4190: b"\x4c\x89\xb0\x40\x01\x00\x00"}}
    for name, rows in layout.items():
        for va, want in rows.items():
            got = bytes(img.blob[img.offset(va):img.offset(va) + len(want)])
            if got != want:
                raise X.EvidenceError("%s layout bytes at %#x: %s" % (name, va, got.hex()))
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
    extents = check_bindings(img)
    lines = generate(img)
    seen = frozenset(SEEN)
    text = "\n".join([HEADER, *lines]) + "\n"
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
        key = f[6].split(" ")[0] if f[5] == "ok" else f[6].split("(")[0]
        counts.setdefault(f[0], {}).setdefault(key, 0)
        counts[f[0]][key] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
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
    print("OK: %d rows from the 2 #115 keyed-map decoders run end to end; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
