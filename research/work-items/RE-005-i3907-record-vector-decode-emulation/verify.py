#!/usr/bin/env python3
"""RE-005 #3907: two #115 vector decoders run with their real record elements.

  vec_addr_sig  0x232be90..0x232c13f with element 0x2455370 ([u8; 20], signature), 96-byte slots,
                as loaded by the map decoder 0x2dd25f0 (lea at 0x2dd25fd)
  vec_addr_u64  0x232d520..0x232d743 with element 0x29356c0 ([u8; 20], u64), 32-byte slots,
                as loaded by the map decoder 0x2dd27c0 (lea at 0x2dd27cd)

The element pointer arrives in rdx and is called indirectly. The element bodies and all their callees
(0x2cd7d20, 0x2cd7ac0, 0x2cd7830, 0x2cd7d90, 0x58225c0, 0x5822700) run as target code. Library calls are
served by recorded test doubles: malloc (a bump allocator that can be told to refuse), sized dealloc,
the allocation-error handler (never returns), RawVec grow_one and the core panic slot. Each row records the
result (elements, capacity), the slice cursor, the stored budget and the library calls in order. The ELF
is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-record-vector-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-record-vector-decode-emulation/verify.py --write  # regenerate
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
# name: (vector body, element body, slot size, element charge, element fields, map caller lea)
VECTORS = {
    "vec_addr_sig": ((0x232BE90, 0x232C13F), (0x2455370, 0x245551C), 0x60, 85, ("a20", "sig"), 0x2DD25FD),
    "vec_addr_u64": ((0x232D520, 0x232D743), (0x29356C0, 0x29357A4), 0x20, 28, ("a20", "u64"), 0x2DD27CD),
}
CALLEES = {0x2CD7D20: 0x2CD7D86, 0x2CD7AC0: 0x2CD7BA5, 0x2CD7830: 0x2CD7953, 0x2CD7D90: 0x2CD7FAC,
           0x58225C0: 0x58226FC, 0x5822700: 0x582270E}
# GOT slot -> R_X86_64_RELATIVE addend, checked against .rela.dyn before any run
RELATIVE = {
    0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F78: 0x5822700,
    0x64DF480: 0x6355830,  # malloc(size)
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF498: 0x141E264,  # allocation error handler (does not return)
    0x64DF848: 0x1681E40,  # core panic with Location
    0x64DF830: 0x1680C10,  # other panic slot of 0x2cd7d90 (never reached)
}
GROW = {"vec_addr_sig": 0x64E4FD8, "vec_addr_u64": 0x64E5018}  # RawVec grow_one per slot size
MALLOC, DEALLOC, HANDLE, PANIC, PANIC2 = 0x6355830, 0x635DE30, 0x141E264, 0x1681E40, 0x1680C10
PREALLOC_ITEMS = {0x60: 0x2AAA, 0x20: 0x8000}  # min(len, this) slots allocated up front

TAG_OK = 0x12
DEC = X.HEAP_BASE + 0x200
OUTV = X.HEAP_BASE + 0x100
INPUT = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x40000
SEEN = set()


class NoReturn(Exception):
    pass


class Harness:
    def __init__(self, img, grow_targets, patches=None, refuse_alloc=False):
        self.img = img
        self.m = X.Machine(img, patches)
        self.events = []
        self.refuse_alloc = refuse_alloc
        real = set(CALLEES)
        for (vs, _), (es, _), *_ in VECTORS.values():
            real.update((vs, es))
        self.m.real = frozenset(real)
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        for slot, target in grow_targets.items():
            self.m.memory.statics[slot] = target
        hooks = {MALLOC: self.malloc, DEALLOC: self.dealloc, HANDLE: self.handle_error, PANIC: self.panic,
                 PANIC2: self.panic}
        for target in grow_targets.values():
            hooks[target] = self.grow_one
        self.m.slots.update(hooks)
        self.slot_size = None

    def alloc(self, size):
        ptr = self.bump
        self.bump = (self.bump + size + 15) & ~15
        if self.bump > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("test arena exhausted")
        return ptr

    def malloc(self, m):
        size = m.regs[X.RDI]
        self.events.append("malloc(%d)" % size)
        m.regs[X.RAX] = 0 if self.refuse_alloc else self.alloc(size)

    def dealloc(self, m):
        self.events.append("dealloc(size=%d,flags=%d)" % (m.regs[X.RSI], m.regs[X.RDX]))

    def handle_error(self, m):
        self.events.append("handle_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_error")

    def panic(self, m):
        self.events.append("panic")
        raise NoReturn("panic")

    def grow_one(self, m):
        vec = m.regs[X.RDI]
        cap, ptr, length = struct.unpack("<QQQ", m.memory.bytes_at(vec, 24))
        new_cap = max(cap * 2, cap + 1, 4)
        new_ptr = self.alloc(new_cap * self.slot_size)
        if length:
            m.memory.copy(new_ptr, ptr, length * self.slot_size)
        m.memory.put_bytes(vec, struct.pack("<QQ", new_cap, new_ptr))
        self.events.append("grow_one(cap=%d)" % cap)

    def run(self, name, raw, limit, start):
        (entry, _), (element, _), slot, _, fields, _ = VECTORS[name]
        m = self.m
        m.memory.reset(0x8000)
        self.events = []
        self.bump = ARENA
        self.slot_size = slot
        m.memory.put_bytes(OUTV, b"\x5a" * 32)
        if raw:
            m.memory.put_bytes(INPUT, raw)
        m.memory.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), start))
        try:
            try:
                m.run(entry, {X.RDI: OUTV, X.RSI: DEC, X.RDX: element})
            finally:
                SEEN.update(m.seen)
            status, output, capacity = self.result(slot, fields)
        except NoReturn as stop:
            status, output, capacity = "noreturn", str(stop), ""
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(DEC, 40))
        consumed = len(raw) - left
        if ptr != INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, capacity, consumed, read, ";".join(self.events) or "-"

    def result(self, slot, fields):
        res = self.m.memory.bytes_at(OUTV, 32)
        if res[0] != TAG_OK:
            return "err", error_text(res, 0), ""
        cap, ptr, length = struct.unpack("<QQQ", res[8:32])
        items = []
        for i in range(length):
            body = self.m.memory.bytes_at(ptr + i * slot, slot)
            parts = [body[0:20].hex()]
            if "u64" in fields:
                parts.append(str(struct.unpack_from("<Q", body, 0x18)[0]))
            else:
                limbs = struct.unpack_from("<8Q", body, 0x18)
                parts.append(",".join(str(v) for v in limbs) + "/" + str(body[0x58]))
            items.append(":".join(parts))
        return "ok", ";".join(items) or "-", str(cap)


def error_text(res, base):
    tag = res[base]
    if tag == 0:
        return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, base + 8)[0]
    if tag == 2:
        return "LimitExceeded"
    if tag == 3:
        return "InvalidIntegerType(%d,%d)" % (res[base + 1], res[base + 2])
    raise X.Halt("unexpected error tag %d" % tag)


def varint(n):
    if n < 0xFB:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfb" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfc" + struct.pack("<I", n)
    return b"\xfd" + struct.pack("<Q", n)


def element(fields, k, wide=False):
    """Encoding of element k: address 0x10+k.., then the u64 or the signature."""
    if not 0 <= k <= 228:
        raise ValueError('element index out of range: %r' % (k,))
    out = bytes((0x10 + k + i) & 0xFF for i in range(20))
    if "u64" in fields:
        return out + (varint(0x1234 + k) if wide else bytes([7 + k]))
    if wide:
        limbs = [varint(v) for v in (0, 0xFA, 0x1234 + k, 0x12345678, M, 0xFB, 7, 0x8877665544332211)]
    else:
        limbs = [bytes([0x21 + k + i]) for i in range(8)]
    return out + b"".join(limbs) + bytes([0x1B + k])


def cases(name):
    _, _, slot, charge, fields, _ = VECTORS[name]
    rows = []
    # 1. Zero to three elements; two elements of mixed widths cut at every byte; 0..2 trailing bytes.
    for n in range(4):
        raw = varint(n) + b"".join(element(fields, k) for k in range(n))
        for pad in range(3):
            rows.append(("plain", raw + bytes(range(0xC0, 0xC0 + pad)), None, 0))
    raw = varint(2) + element(fields, 0, True) + element(fields, 1, True)
    for cut in range(len(raw)):
        rows.append(("plain", raw[:cut], None, 0))
    # 2. An invalid marker in the last varint slot of element 1 of 3, on the fast path and cut after it.
    good = [element(fields, k) for k in range(3)]
    for marker, payload in ((b"\xfe", bytes(16)), (b"\xff", bytes(8))):
        bad = good[1][:-2] + marker + payload if "sig" in fields else good[1][:-1] + marker + payload
        rows.append(("plain", varint(3) + good[0] + bad + good[2], None, 0))
        head = varint(3) + good[0] + (good[1][:-2] if "sig" in fields else good[1][:-1]) + marker
        rows.append(("plain", head, None, 0))
    # 3. Length markers: noncanonical, invalid, and lengths far above the input (preallocation bound).
    for prefix in (b"\xfb\x02\x00", b"\xfc\x01\x00\x00\x00", b"\xfe", b"\xff" + bytes(8)):
        rows.append(("plain", prefix + good[0] + good[1], None, 0))
    for n in (PREALLOC_ITEMS[slot] - 1, PREALLOC_ITEMS[slot], PREALLOC_ITEMS[slot] + 1, 1 << 40):
        rows.append(("plain", varint(n) + good[0], None, 0))
    # 4. Budget: the up-front claim (8 + slot * n) and the real per-element charge (8 + charge * n).
    for n in (1, 2, 3):
        raw = varint(n) + b"".join(element(fields, k) for k in range(n))
        up_front, real = 8 + slot * n, 8 + charge * n
        for limit in sorted({7, 8, real - 1, real, up_front - 1, up_front, up_front + 1}):
            rows.append(("plain", raw, limit, 0))
        rows.append(("plain", raw, 100 + up_front, 100))
        rows.append(("plain", raw, 100 + up_front, 101))
        rows.append(("plain", raw, M, M - up_front))
        rows.append(("plain", raw, M, M - up_front + 1))
        rows.append(("plain", raw, M - 1, M - up_front))
    # A length whose slot product overflows, and one whose add overflows, under a limit.
    rows.append(("plain", varint(M // slot + 1) + good[0], M, 0))
    rows.append(("plain", varint(3) + good[0], M, M - 8 - 2 * slot))
    # 5. Truncation inside element 2 of 3 under a limit that admits the whole vector.
    raw = varint(3) + b"".join(element(fields, k, True) for k in range(3))
    first_two = len(varint(3) + element(fields, 0, True) + element(fields, 1, True))
    for cut in range(first_two, len(raw), 3):
        rows.append(("plain", raw[:cut], 8 + 3 * slot, 0))
    # 6. Refused allocation: one element and a length above the preallocation bound.
    rows.append(("refuse", varint(1) + good[0], None, 0))
    rows.append(("refuse", varint(PREALLOC_ITEMS[slot] + 5) + good[0], None, 0))
    return rows


HEADER = "kind\tinput\tlimit\tstart_read\tstatus\toutput\tcapacity\tconsumed\tbytes_read\tcalls"


def generate(img, patches=None, safe=False):
    grow = {GROW[name]: 0xF0000300 + i * 0x10 for i, name in enumerate(VECTORS)}
    plain = Harness(img, grow, patches)
    refusing = Harness(img, grow, patches, refuse_alloc=True)
    lines = []
    for name in VECTORS:
        for mode, raw, limit, start in cases(name):
            h = plain if mode == "plain" else refusing
            kind = name if mode == "plain" else name + "_refuse"
            try:
                status, output, cap, consumed, read, calls = h.run(name, raw, limit, start)
                lines.append("\t".join((kind, raw.hex() or "-", "-" if limit is None else str(limit), str(start),
                                        status, output, cap, str(consumed), str(read), calls)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s" % exc)
    return lines


MUTANTS = (
    (0x232BED2, 0x60, 0x58, "vec_addr_sig: up-front slot charge 0x60 -> 0x58"),
    (0x232BF2F, 0xAA, 0xA9, "vec_addr_sig: preallocation bound compare 0x2aaa -> 0x2aa9"),
    (0x232BFF7, 0xA0, 0xA8, "vec_addr_sig: per-element refund 0x60 -> 0x58"),
    (0x232C011, 0x01, 0x00, "vec_addr_sig: element Err tag 1 -> 0"),
    (0x232D564, 0x05, 0x04, "vec_addr_u64: up-front slot charge 32 -> 16"),
    (0x232D66D, 0x01, 0x00, "vec_addr_u64: element Err tag 1 -> 0"),
)


def check_bindings(img):
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    for slot in GROW.values():
        if slot not in rel:
            raise X.EvidenceError("grow_one slot %#x has no RELATIVE entry" % slot)
    spans = dict(CALLEES)
    for name, ((vs, ve), (es, ee), _, _, _, lea) in VECTORS.items():
        spans[vs], spans[es] = ve, ee
        row = X.decode(lambda va, n: img.blob[img.offset(va):img.offset(va) + n], lea)
        target = lea + row.size + struct.unpack_from("<i", img.blob, img.offset(lea) + 3)[0]
        if img.blob[img.offset(lea):img.offset(lea) + 3] != b"\x48\x8d\x15" or target != es:
            raise X.EvidenceError("%s: lea at %#x does not load %#x into rdx" % (name, lea, es))
    for start, end in spans.items():
        if img.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    return {name: "%#x" % rel[slot] for name, slot in GROW.items()}


def coverage(img, seen):
    out = {}
    spans = {name: v[0] for name, v in VECTORS.items()}
    for start, end in CALLEES.items():
        spans["%#x" % start] = (start, end)
    for name, (start, end) in spans.items():
        starts = [r.va for r in X.decode_range(img, start, end)]
        missed = [va for va in starts if va not in seen]
        out[name] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts),
                     "interpreted": len(starts) - len(missed), "not_reached": ["%#x" % va for va in missed]}
    return out


def main():
    img = X.load_image()
    grow_bindings = check_bindings(img)
    lines = generate(img)
    seen = frozenset(SEEN)
    text = "\n".join([HEADER, *lines]) + "\n"
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        changed = sum(1 for line in generate(img, {va: replacement}, safe=True) if line not in reference)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = f[5].split("(")[0] if f[4] != "ok" else "ok"
        counts.setdefault(f[0], {}).setdefault(key, 0)
        counts[f[0]][key] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "grow_one_bindings": grow_bindings,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(img, seen),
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
    print("OK: %d rows from 2 #115 vector decoders with real record elements; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
