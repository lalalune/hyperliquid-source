#!/usr/bin/env python3
"""RE-005 #3907: both #115 GreetingHash decoders run end to end on variants 0 and 2.

  greet_a  0x2ce1dc0  greet_b  0x582b520

Variant 0 (`Signatures`) is a 32-byte hash, two vectors of 72-byte signatures and a second 32-byte
hash. Variant 2 (`Fixed`) is three 2,064-byte records (two usize fields and 2,048 bytes), boxed after
the third. Everything from the tag reader to the vector growth, the box allocation and the drop of
finished vectors on a later error runs here as target code. Only library calls are recorded test
doubles: malloc, realloc, sized dealloc, memcpy, memmove, the allocation-error handlers and the core
panic entries. Each row records the result (both vectors with the input signatures they hold, in
order, and both hashes; or the three records), or the error, the cursor, the stored budget and every
allocator call in order. The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never
executed.

    python3 research/work-items/RE-005-i3907-greeting-hash-variants-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-greeting-hash-variants-emulation/verify.py --write  # regenerate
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
SIG, RECORD, BOX = 72, 0x810, 0x1830
# Every function interpreted as target code; each must be an FDE start (extents are checked and recorded).
REAL = (
    # shared varint readers (through the GOT) and the RawVec growth path (GOT 0x64e0070)
    0x5822490, 0x58225C0, 0x5822700, 0x5822710, 0x14CA8C0, 0x14CAB60,
    # greet_a: decoder (it inlines the Fixed box), u32 tag, vector of signatures, signature, its limb
    # group and varint readers, the last-hash wrapper and reader, the drop of both vectors, the record
    # (two usize fields and 2,048 bytes) and its field reader
    0x2CE1DC0, 0x2CD79C0, 0x232CFE0, 0x2E3C0F0, 0x2CD7D90, 0x2CD7AC0, 0x2941350, 0x2CD7CA0, 0x2C9CBB0,
    0x2CD9710, 0x2CD7BB0,
    # greet_b: decoder, u32 tag, vector of signatures, signature, limb group and varint readers, last
    # hash, drop of both vectors, Fixed body, record, its field reader and byte-array reader
    0x582B520, 0x5821150, 0x58253F0, 0x542EFE0, 0x5821540, 0x5821250, 0x5434B30, 0x5821430, 0x57E26B0,
    0x4E05C10, 0x5968840, 0x5821340, 0x58214B0,
)
# GOT slots (R_X86_64_RELATIVE) the run goes through; checked against .rela.dyn.
RELATIVE = {
    0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F70: 0x5822490, 0x64E7F78: 0x5822700,
    0x64E7F80: 0x5822710, 0x64E7F88: 0x5822700,  # varint width readers
    0x64E0070: 0x14CA8C0,  # RawVec grow (both vectors of signatures)
    0x64DF480: 0x6355830,  # malloc(size)
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF588: 0x635A7A0,  # realloc(ptr, size)
    0x64DF580: 0x635A790,  # aligned realloc (never reached: align 8)
    0x64DF590: 0x63577F0,  # aligned alloc (never reached: align 8)
    0x64DF498: 0x141E264,  # RawVec allocation error handler (align, size; does not return)
    0x64DF490: 0x141E251,  # allocation error handler used for the box (align, size; does not return)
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
ARENA = X.HEAP_BASE + 0x80000
STEP_LIMIT = 40_000_000
SEEN = set()
FOUND = set()
SLOTS = set()


class Uniform(list):
    """Input items that are all equal (the growth input); entries are reported as 'u'."""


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
        self.refuse = refuse  # refuse the n-th allocation (1-based), or None
        if DISCOVER:
            self.m.memory.statics = Touched(img.relative())
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        for slot, name in IMPORTS.items():
            self.m.memory.statics[slot] = FAKE[name]
        hooks = {MALLOC: self.malloc, DEALLOC: self.dealloc, REALLOC: self.realloc, AREALLOC: self.never,
                 AALLOC: self.never, HANDLE: self.handle_error, HANDLE_BOX: self.handle_alloc_error,
                 FAKE["memcpy"]: self.memcpy, FAKE["memmove"]: self.memcpy, FAKE["memcmp"]: self.never}
        for target in PANICS:
            hooks[target] = self.panic
        self.m.slots.update(hooks)
        if DISCOVER:
            self.m.real = Everything(hooks)

    # allocator doubles -------------------------------------------------------------------------------
    def alloc(self, size):
        self.count += 1
        if self.refuse == self.count:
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
        raise X.Halt("unexpected library path reached")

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

    # run ---------------------------------------------------------------------------------------------
    def run(self, name, raw, limit, items):
        m = self.m
        m.memory.reset(0x8000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, ARENA
        m.memory.put_bytes(OUTV, b"\x5a" * 128)
        if raw:
            m.memory.put_bytes(INPUT, raw)
        m.memory.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), 0))
        try:
            try:
                m.run(DECODERS[name], {X.RDI: OUTV, X.RSI: DEC})
            finally:
                SEEN.update(m.seen)
            status, output = self.result(items)
        except NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(DEC, 40))
        consumed = len(raw) - left
        if ptr != INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, consumed, read, ";".join(self.events) or "-"

    def which(self, blob, items):
        """Index of the one input item with exactly these in-memory bytes ('u' if the items are uniform)."""
        hits = [i for i, v in enumerate(items) if v == blob]
        if isinstance(items, Uniform):
            if not hits:
                raise X.Halt("container entry matches no input item")
            return "u"
        if len(hits) != 1:
            raise X.Halt("container entry matches %d input items" % len(hits))
        return str(hits[0])

    def vector(self, at, items):
        """One Vec<signature>: (cap, ptr, len); the allocation must hold exactly cap * 72 bytes."""
        mem = self.m.memory
        cap, ptr, length = struct.unpack("<3Q", mem.bytes_at(at, 24))
        if cap == 0:
            if ptr != 8:
                raise X.Halt("empty vector pointer")
        elif self.sizes.get(ptr) != cap * SIG:
            raise X.Halt("vector capacity and allocation disagree")
        if length > cap:
            raise X.Halt("vector length exceeds capacity")
        out = [self.which(mem.bytes_at(ptr + SIG * i, SIG - 7), items) for i in range(length)]
        if out and all(x == "u" for x in out):
            body = "u*%d" % len(out)
        else:
            body = ",".join(out) or "-"
        return "cap=%d len=%d|%s" % (cap, length, body)

    def result(self, items):
        mem = self.m.memory
        res = mem.bytes_at(OUTV, 128)
        tag = struct.unpack_from("<Q", res, 0)[0]
        live = ",".join(map(str, sorted(self.sizes.values()))) or "-"
        if tag == NICHE + 4:
            return "err", self.error_text(res, 8)
        if tag == NICHE + 1:
            return "ok", "signatures first=%s left=%s right=%s last=%s live=%s" % (
                res[0x38:0x58].hex(), self.vector(OUTV + 8, items), self.vector(OUTV + 0x20, items),
                res[0x58:0x78].hex(), live)
        if tag == NICHE + 3:
            ptr = struct.unpack_from("<Q", res, 8)[0]
            if self.sizes.get(ptr) != BOX:
                raise X.Halt("box allocation size")
            out, fields = [], []
            for k in range(3):
                blob = mem.bytes_at(ptr + RECORD * k, RECORD)
                out.append(self.which(blob, items))
                fields.append("%x:%x" % struct.unpack_from("<QQ", blob, 0x800))
            return "ok", "fixed records=%s fields=%s live=%s" % (",".join(out), ",".join(fields), live)
        raise X.Halt("unexpected result tag %#x" % tag)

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


def signature(idx):
    """Wire bytes of signature idx and its in-memory limbs + recovery (65 bytes). Limbs use every width."""
    limbs = [idx, 0xFA, 0xFB + idx, 0x10000 + idx, (1 << 32) | idx, 0, (idx * 7) & 0xFF, M - idx]
    rec = (0x1B + idx) & 0xFF
    return b"".join(varint(x) for x in limbs) + bytes([rec]), struct.pack("<8Q", *limbs) + bytes([rec])


ZERO_SIG = (b"\x00" * 9, b"\x00" * 65)
FIRST = bytes(range(0x10, 0x30))
LAST = bytes(range(0xA0, 0xC0))


def build_sigs(left, right, tag=b"\x00", count=None):
    """Variant 0 wire bytes; signatures are numbered across both vectors (left first)."""
    wire, items = [tag, FIRST], []
    for n, declared in ((left, None if count is None else count[0]), (right, None if count is None else count[1])):
        wire.append(varint(n if declared is None else declared))
        for _ in range(n):
            w, v = signature(len(items))
            wire.append(w)
            items.append(v)
    wire.append(LAST)
    return b"".join(wire), items


def record(idx, f0, f1):
    body = bytes(((i * (2 * idx + 3)) + 0x40 * idx + (i >> 8)) & 0xFF for i in range(2048))
    return varint(f0) + varint(f1) + body, body + struct.pack("<QQ", f0, f1)


FIELDS = ((0, 1), (0xFA, 0xFB), (0x12345678, M))


def build_fixed(fields=FIELDS, tag=b"\x02"):
    wire, items, starts = [tag], [], []
    for k, (f0, f1) in enumerate(fields):
        starts.append(sum(map(len, wire)))
        w, v = record(k, f0, f1)
        wire.append(w)
        items.append(v)
    return b"".join(wire), items, starts


def cases():
    out = []
    # 1. Variant 0, well-formed: empty and non-empty vectors, then a left vector one past the
    #    1 MiB preallocation (14,563 signatures), so it grows by realloc.
    for left, right in ((0, 0), (1, 0), (0, 1), (2, 3), (5, 1), (17, 9)):
        out.append(("sigs", build_sigs(left, right), None))
    n = 0x38E4
    raw = b"\x00" + FIRST + varint(n) + ZERO_SIG[0] * n + b"\x00" + LAST
    out.append(("sigs_grow", (raw, Uniform([ZERO_SIG[1]])), None))
    # 2. Variant 0 declared lengths: at and past the preallocation bound, huge, and a 72 * n overflow,
    #    each with one signature present and nothing after; with and without a limit.
    for declared in (0x38E3, 0x38E4, 1 << 32, (1 << 61) - 1, 1 << 61, M // 72 + 1, M):
        raw, items = build_sigs(1, 0, count=(declared, 0))
        raw = raw[: 1 + 32 + len(varint(declared)) + len(signature(0)[0])]
        out.append(("declared", (raw, items), None))
        out.append(("declared_limit", (raw, items), 1 << 40))
    # 3. Variant 0 with an invalid limb marker (0xfe, 0xff) in the left and the right vector.
    raw, items = build_sigs(1, 1)
    first_sig = 1 + 32 + 1
    second_sig = first_sig + len(signature(0)[0]) + 1
    for at, marker in ((first_sig, 0xFE), (first_sig + 1, 0xFF), (second_sig + 2, 0xFE)):
        bad = bytearray(raw)
        bad[at] = marker
        out.append(("marker", (bytes(bad), items), None))
    # 4. Tag encodings of 0 and 2.
    out.append(("tag", build_sigs(1, 0, tag=b"\xfb\x00\x00"), None))
    raw, items, _ = build_fixed(tag=b"\xfc\x02\x00\x00\x00")
    out.append(("tag", (raw, items), None))
    # 5. Variant 0 truncation at every byte, and every limit up to one past what it needs.
    raw, items = build_sigs(2, 1)
    for cut in range(len(raw)):
        out.append(("cut", (raw[:cut], items), None))
    for limit in range(0, 281):  # the input needs 279
        out.append(("limit", (raw, items), limit))
    # 6. Variant 2, well-formed with fields of every width, and with u64::MAX fields.
    raw, items, starts = build_fixed()
    out.append(("fixed", (raw, items), None))
    out.append(("fixed", build_fixed(((M, M), (0, 0), (1 << 32, 0xFFFF)))[:2], None))
    # 7. Variant 2 truncated inside and at the edges of each field of each record.
    marks = set()
    for k, s in enumerate(starts):
        f0, f1 = FIELDS[k]
        a, b = len(varint(f0)), len(varint(f1))
        for d in (0, 1, a, a + 1, a + b, a + b + 1, a + b + 1024, a + b + 2047):
            marks.add(s + d)
    marks.add(len(raw) - 1)
    for cut in sorted(marks):
        out.append(("cut_fixed", (raw[:cut], items), None))
    # 8. Variant 2 invalid field markers.
    for k in range(3):
        for at, marker in ((0, 0xFE), (len(varint(FIELDS[k][0])), 0xFF)):
            bad = bytearray(raw)
            bad[starts[k] + at] = marker
            out.append(("marker_fixed", (bytes(bad), items), None))
    # 9. Variant 2 limits at and around each claim (tag, each field, each byte array).
    limits = set(range(0, 30))
    for k in range(3):
        base = 4 + 2064 * k
        for d in (7, 8, 9, 15, 16, 17, 2063, 2064, 2065):
            limits.add(base + d)
    for limit in sorted(limits):
        out.append(("limit_fixed", (raw, items), limit))
    return out


def refusal_cases():
    """Refuse one allocation: either vector buffer, the growth realloc, or the box."""
    out = []
    raw, items = build_sigs(2, 1)
    out.append(("refuse1", (raw, items), 1))
    out.append(("refuse2", (raw, items), 2))
    n = 0x38E4
    raw = b"\x00" + FIRST + varint(n) + ZERO_SIG[0] * n + b"\x00" + LAST
    out.append(("refuse_grow", (raw, Uniform([ZERO_SIG[1]])), 2))
    raw, items, _ = build_fixed()
    out.append(("refuse_box", (raw, items), 1))
    return out


HEADER = "decoder\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"


def generate(img, patches=None, safe=False):
    plain = Harness(img, patches)
    lines = []
    jobs = [(kind, raw, items, limit, None) for kind, (raw, items), limit in cases()]
    jobs += [(kind, raw, items, None, n) for kind, (raw, items), n in refusal_cases()]
    only = os.environ.get("KIND")
    for name in [n for n in DECODERS if os.environ.get("ONLY", n) == n]:
        for kind, raw, items, limit, refuse in jobs:
            if only and not kind.startswith(only):
                continue
            h = plain if refuse is None else Harness(img, patches, refuse)
            try:
                status, output, consumed, read, calls = h.run(name, raw, limit, items)
                lines.append("\t".join((name, kind, raw.hex() or "-", "-" if limit is None else str(limit),
                                        "-" if refuse is None else str(refuse), status, output, str(consumed),
                                        str(read), calls)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s\t%s" % (name, exc))
    return lines


MUTANTS = (
    (0x582547D, 0xE3, 0xE4, "greet_b vector 0x58253f0: preallocated capacity cap 14563 -> 14564 signatures"),
    (0x232D06F, 0xE3, 0xE4, "greet_a vector 0x232cfe0: preallocated capacity cap 14563 -> 14564 signatures"),
    (0x57E26BA, 0x74, 0xEB, "greet_b drop 0x57e26b0: the left vector is never freed"),
    (0x2C9CBBA, 0x74, 0xEB, "greet_a drop 0x2c9cbb0: the left vector is never freed"),
    (0x4E05D94, 0x30, 0x38, "greet_b Fixed 0x4e05c10: box of 0x1830 -> 0x1838 bytes"),
    (0x582BC03, 0x01, 0x00, "greet_b: the last-hash result test is inverted"),
    (0x2CE1E3B, 0x02, 0x03, "greet_a: tag 2 no longer selects the Fixed variant"),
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
        (ROOT / "work" / "variants.tsv").write_text("\n".join([HEADER, *lines]) + "\n")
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
        key = f[6].split(" ")[0] if f[5] == "ok" else f[6].split("(")[0]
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
    print("OK: %d rows from the 2 #115 GreetingHash decoders on variants 0 and 2 (copies agree on %d of %d); "
          "%d target mutants detected" % (len(lines), len(per["greet_a"]), len(per["greet_a"]), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
