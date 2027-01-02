#!/usr/bin/env python3
"""RE-005 #3907: container decoders of node #115 interpreted against crafted inputs.

Interprets three pinned #115 bodies with the shared offline interpreter tools/x86_115.py (the ELF is
read as data after its SHA-256 check and never executed):

  vec_u8_a   0x5824b60..0x5824c59  Vec<u8> decode (length via 0x5821250)
  vec_u8_b   0x232bd60..0x232be87  second Vec<u8> copy (length via 0x2cd7ac0)
  vec_t400   0x5824570..0x582483c  Vec<T> decode, 400-byte elements, element decoder passed in RDX

The varint length readers and their slow paths are interpreted too (0x5821250, 0x2cd7ac0,
0x58225c0, 0x5822700). Library calls are served by recorded test doubles: calloc/malloc (bump
allocator that can be told to refuse), memcpy, sized dealloc, RawVec grow_one, the element drop
0x5b50990, the allocation-error handler 0x141e264 (never returns), the core panic slot, and for
vec_t400 an element decoder that consumes one input byte (no budget charge): byte 0xEE returns
InvalidBooleanValue(0xEE), empty input returns UnexpectedEnd{additional: 1}, otherwise 400 bytes of
that value. Every row records the result, the slice cursor (consumed) and the stored budget
(bytes_read), so failures are compared on state as well as on the error.

    python3 research/work-items/RE-005-i3907-container-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-container-decode-emulation/verify.py --write  # regenerate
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

VEC_U8_A = (0x5824B60, 0x5824C59)
VEC_U8_B = (0x232BD60, 0x232BE87)
VEC_T400 = (0x5824570, 0x582483C)
U64_A = 0x5821250
U64_B = 0x2CD7AC0
U64_SLOW = 0x58225C0
INVALID_INT = 0x5822700

# GOT slot -> expected R_X86_64_RELATIVE addend (checked against .rela.dyn before any run)
RELATIVE = {
    0x64E6C38: U64_SLOW,
    0x64E6C40: INVALID_INT,
    0x64E7F78: INVALID_INT,
    0x64DF480: 0x6355830,  # malloc(size) used by vec_t400
    0x64DF598: 0x6355900,  # calloc(1, len) used by both Vec<u8> copies
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF498: 0x141E264,  # allocation / capacity error handler (does not return)
    0x64EBB98: 0x59633B0,  # RawVec grow_one
    0x64DF848: 0x1681E40,  # core panic with Location
}
MEMCPY_SLOT = 0x64DF508  # R_X86_64_GLOB_DAT memcpy
DROP_ELEMENTS = 0x5B50990
UNDERFLOW_LOCATION = 0x64B0FF0  # z_forks/bincode-fork/src/de/decoder.rs:93:13

TAG_OK = 0x12
ELEM = 0x190
ERR_NICHE = 0x8000000000000000
DEC = X.HEAP_BASE + 0x200
OUTV = X.HEAP_BASE + 0x100
INPUT = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x10000


class NoReturn(Exception):
    pass


class Harness:
    def __init__(self, img, refuse_alloc=False):
        self.img = img
        self.m = X.Machine(img)
        self.events = []
        self.bump = ARENA
        self.refuse_alloc = refuse_alloc
        self.m.real = frozenset({U64_A, U64_B, U64_SLOW, INVALID_INT})
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        hooks = {
            0x6355830: self.malloc, 0x6355900: self.calloc, 0x635DE30: self.dealloc,
            0x141E264: self.handle_error, 0x59633B0: self.grow_one, 0x1681E40: self.panic,
        }
        for target, hook in hooks.items():
            self.m.slots[target] = hook
        self.m.memory.statics[MEMCPY_SLOT] = 0xF0000100
        self.m.slots[0xF0000100] = self.memcpy
        self.m.calls[DROP_ELEMENTS] = self.drop_elements
        self.elem_target = 0xF0000200
        self.m.slots[self.elem_target] = self.element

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

    def calloc(self, m):
        count, size = m.regs[X.RDI], m.regs[X.RSI]
        self.events.append("calloc(%d,%d)" % (count, size))
        if self.refuse_alloc:
            m.regs[X.RAX] = 0
            return
        ptr = self.alloc(count * size)
        m.memory.put_bytes(ptr, bytes(count * size))
        m.regs[X.RAX] = ptr

    def dealloc(self, m):
        self.events.append("dealloc(size=%d,flags=%d)" % (m.regs[X.RSI], m.regs[X.RDX]))

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[X.RAX] = dst

    def handle_error(self, m):
        self.events.append("handle_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_error")

    def panic(self, m):
        path, line, col = self.img.location(m.regs[X.RDI], self.img.relative())
        self.events.append("panic(%s:%d:%d)" % (path, line, col))
        raise NoReturn("panic")

    def grow_one(self, m):
        # Test double for alloc::raw_vec grow_one over 400-byte, 8-aligned elements.
        vec = m.regs[X.RDI]
        cap, ptr, length = struct.unpack("<QQQ", m.memory.bytes_at(vec, 24))
        new_cap = max(cap * 2, cap + 1, 4)
        new_ptr = self.alloc(new_cap * ELEM)
        if length:
            m.memory.copy(new_ptr, ptr, length * ELEM)
        m.memory.put_bytes(vec, struct.pack("<QQ", new_cap, new_ptr))
        self.events.append("grow_one(cap=%d)" % cap)

    def drop_elements(self, m):
        vec = m.regs[X.RDI]
        _, _, length = struct.unpack("<QQQ", m.memory.bytes_at(vec, 24))
        self.events.append("drop_elements(%d)" % length)

    def element(self, m):
        out, dec = m.regs[X.RDI], m.regs[X.RSI]
        ptr, left = struct.unpack("<QQ", m.memory.bytes_at(dec + 0x10, 16))
        if left == 0:
            m.memory.put_bytes(out, struct.pack("<QBxxxxxxxQ", ERR_NICHE, 0, 1))
            return
        byte = m.memory.bytes_at(ptr, 1)[0]
        m.memory.put_bytes(dec + 0x10, struct.pack("<QQ", ptr + 1, left - 1))
        if byte == 0xEE:
            m.memory.put_bytes(out, struct.pack("<QBB", ERR_NICHE, 8, byte))
            return
        m.memory.put_bytes(out, bytes([byte]) * ELEM)

    def run(self, entry, raw, limit, bytes_read, elem=False):
        m = self.m
        m.memory.put_bytes(OUTV, b"\x5a" * 32)
        if raw:
            m.memory.put_bytes(INPUT, raw)
        has_limit = 0 if limit is None else 1
        m.memory.put_bytes(DEC, struct.pack("<QQQQQ", has_limit, limit or 0, INPUT, len(raw), bytes_read))
        args = {X.RDI: OUTV, X.RSI: DEC}
        if elem:
            args[X.RDX] = self.elem_target
        try:
            try:
                m.run(entry, args)
            finally:
                SEEN.update(m.seen)
            outcome = self.result(elem)
        except NoReturn as stop:
            outcome = ("noreturn", str(stop))
        _, _, new_ptr, new_len, new_read = struct.unpack("<QQQQQ", m.memory.bytes_at(DEC, 40))
        consumed = len(raw) - new_len
        if new_ptr != INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return outcome, consumed, new_read

    def result(self, elem):
        m = self.m
        res = m.memory.bytes_at(OUTV, 32)
        tag = res[0]
        if tag == TAG_OK:
            cap, ptr, length = struct.unpack("<QQQ", res[8:32])
            if elem:
                body = m.memory.bytes_at(ptr, length * ELEM) if length else b""
                values = []
                for i in range(length):
                    chunk = body[i * ELEM:(i + 1) * ELEM]
                    if chunk != bytes([chunk[0]]) * ELEM:
                        raise X.Halt("element %d not copied intact" % i)
                    values.append(chunk[0])
                return ("ok", bytes(values).hex(), cap)
            data = m.memory.bytes_at(ptr, length) if length else b""
            if length == 0 and ptr != 1:
                raise X.Halt("empty Vec<u8> pointer is not dangling 1: %#x" % ptr)
            return ("ok", data.hex(), cap)
        if tag == 0:
            return ("err", "UnexpectedEnd(%d)" % struct.unpack("<Q", res[8:16])[0], None)
        if tag == 1:
            return ("err", "InvalidBytesLength", None)
        if tag == 2:
            return ("err", "LimitExceeded", None)
        if tag == 3:
            return ("err", "InvalidIntegerType(%d,%d)" % (res[1], res[2]), None)
        if tag == 8:
            return ("err", "InvalidBooleanValue(%d)" % res[1], None)
        raise X.Halt("unexpected result tag %d" % tag)


def prefix(n):
    if n < 251:
        return bytes([n])
    if n < 1 << 16:
        return b"\xfb" + struct.pack("<H", n)
    if n < 1 << 32:
        return b"\xfc" + struct.pack("<I", n)
    return b"\xfd" + struct.pack("<Q", n)


def u8_cases():
    body = bytes(range(1, 40))
    cases = []
    # length prefix failures
    for raw in (b"", b"\xfb", b"\xfb\x05", b"\xfc\x01\x00", b"\xfd\x01", b"\xfe\x00", b"\xff", b"\xfe" + bytes(8)):
        cases.append((raw, None, 0))
    # every payload length against a short body: exact, truncated by one, oversized
    for n in (0, 1, 2, 7, 8, 9, 16, 38, 39):
        for have in sorted({max(n - 1, 0), n, n + 1}):
            cases.append((prefix(n) + body[:have], None, 0))
    # noncanonical and wide prefixes of the same length
    for raw in (b"\xfb\x03\x00abc", b"\xfc\x03\x00\x00\x00abc", b"\xfd\x03" + bytes(7) + b"abc",
                b"\xfb\xfb\x00" + bytes(251), b"\xfb\xfb\x00" + bytes(250)):
        cases.append((raw, None, 0))
    # oversized lengths that only the slice check refuses
    for n in (40, 1 << 16, (1 << 32) + 5, (1 << 63) - 1, 1 << 63, (1 << 64) - 1):
        cases.append((prefix(n) + b"abc", None, 0))
    # budget: below, at, above the limit; charge before the slice check; addition overflow
    wire = prefix(5) + b"hello"
    # the length read charges 8 bytes whatever its encoding, then the payload charges its length
    for limit in (0, 7, 8, 12, 13, 14):
        cases.append((wire, limit, 0))
    m = (1 << 64) - 1
    for start, limit in ((10, 22), (10, 23), (10, 24), (m - 8, m), (m - 12, m), (m - 13, m), (m - 7, m)):
        cases.append((wire, limit, start))
    for raw, limit, start in ((prefix(9) + b"abc", 100, 0), (prefix(9) + b"abc", 5, 0),
                              (prefix((1 << 64) - 1) + b"abc", 1 << 40, 0), (prefix((1 << 64) - 1) + b"abc", (1 << 64) - 1, 9)):
        cases.append((raw, limit, start))
    return cases


def t400_cases():
    cases = []
    for raw in (b"", b"\xfb\x01", b"\xfe" + bytes(8), b"\xff"):
        cases.append((raw, None, 0))
    for raw in (prefix(0), prefix(1) + b"\x07", prefix(3) + b"\x01\x02\x03", prefix(3) + b"\x01\x02",
                prefix(3) + b"\x01\xee\x03", prefix(4) + b"\xee", prefix(2) + b"\x09\x0a\x0b"):
        cases.append((raw, None, 0))
    # charge len*400 with the stored-before-compare rule, multiply overflow and add overflow
    wire = prefix(2) + b"\x11\x22"
    for limit in (0, 8, 807, 808, 809):
        cases.append((wire, limit, 0))
    big = (1 << 64) // ELEM + 1
    for raw, limit, start in ((prefix(big) + b"\x01", (1 << 64) - 1, 0),
                              (prefix(big - 1) + b"\x01", (1 << 64) - 1, 0),
                              (wire, (1 << 64) - 1, (1 << 64) - 800),
                              (wire, (1 << 64) - 1, (1 << 64) - 802),
                              (wire, (1 << 64) - 1, (1 << 64) - 1 - 808),
                              (wire, (1 << 64) - 1, (1 << 64) - 808),
                              (prefix(3) + b"\x01\xee\x03", 10_000, 50),
                              (prefix(3) + b"\x01\x02", 10_000, 0)):
        cases.append((raw, limit, start))
    # preallocation cap 1 MiB / 400 = 2621 elements, and one past it
    for n in (2621, 2622):
        cases.append((prefix(n) + bytes([(i % 200) + 1 for i in range(n)]), None, 0))
    return cases


SEEN = set()


def generate(img):
    rows = []
    for name, (start, end), u64 in (("vec_u8_a", VEC_U8_A, U64_A), ("vec_u8_b", VEC_U8_B, U64_B)):
        if img.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed for %s" % name)
        for raw, limit, start_read in u8_cases():
            h = Harness(img)
            outcome, consumed, read = h.run(start, raw, limit, start_read)
            rows.append(row(name, raw, limit, start_read, outcome, consumed, read, h.events))
        for raw in (prefix(3) + b"abc", prefix(300) + bytes(300)):
            h = Harness(img, refuse_alloc=True)
            outcome, consumed, read = h.run(start, raw, None, 0)
            rows.append(row(name + "_refuse", raw, None, 0, outcome, consumed, read, h.events))
    start, end = VEC_T400
    if img.exact_fde(start) != (start, end):
        raise X.EvidenceError("FDE extent changed for vec_t400")
    for raw, limit, start_read in t400_cases():
        h = Harness(img)
        outcome, consumed, read = h.run(start, raw, limit, start_read, elem=True)
        rows.append(row("vec_t400", raw, limit, start_read, outcome, consumed, read, h.events))
    h = Harness(img, refuse_alloc=True)
    raw = prefix(2) + b"\x01\x02"
    outcome, consumed, read = h.run(start, raw, 5000, 0, elem=True)
    rows.append(row("vec_t400_refuse", raw, 5000, 0, outcome, consumed, read, h.events))
    lines = ["kind\tinput\tlimit\tstart_read\tstatus\toutput\tcapacity\tconsumed\tbytes_read\tcalls"]
    lines.extend("\t".join(r) for r in rows)
    return "\n".join(lines) + "\n", rows


def row(kind, raw, limit, start_read, outcome, consumed, read, events):
    shown = raw.hex()
    status, output = outcome[0], outcome[1]
    capacity = "" if len(outcome) < 3 or outcome[2] is None else str(outcome[2])
    return (kind, shown, "-" if limit is None else str(limit), str(start_read), status, output, capacity,
            str(consumed), str(read), ";".join(events) or "-")


def check_relocations(img):
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    kinds = {}
    for slot, kind, _, _ in img.relocations():
        if slot in kinds:
            raise X.EvidenceError("duplicate relocation slot %#x" % slot)
        kinds[slot] = kind
    if kinds.get(MEMCPY_SLOT) != 6:
        raise X.EvidenceError("memcpy slot is not GLOB_DAT")
    if img.location(UNDERFLOW_LOCATION, rel) != ("z_forks/bincode-fork/src/de/decoder.rs", 93, 13):
        raise X.EvidenceError("underflow Location changed")


def mutants(img, reference):
    """One-byte changes to the target must change rows or halt."""
    edits = [
        (0x5824B99, 0x73, "vec_u8_a: jb->jae on budget add overflow"),
        (0x5824BA6, 0x77, "vec_u8_a: jbe->ja on limit compare"),
        (0x5824BDB, 0x72, "vec_u8_a: jae->jb on slice check"),
        (0x232BDD8, 0x77, "vec_u8_b: jbe->ja on slice check"),
        (0x58245C8, 0x77, "vec_t400: jbe->ja on limit compare"),
        (0x58246A2 + 2, 0x71, "vec_t400: unclaim subtracts 0x18f instead of 0x190"),
    ]
    results = []
    for va, byte, label in edits:
        if img.blob[img.offset(va)] == byte:
            raise X.EvidenceError("mutant does not change the byte at %#x" % va)
        patched = {va: byte}
        changed = 0
        for kind, entry, cases, elem in (("vec_u8_a", VEC_U8_A[0], u8_cases(), False),
                                         ("vec_u8_b", VEC_U8_B[0], u8_cases(), False),
                                         ("vec_t400", VEC_T400[0], t400_cases()[:-2], True)):
            if not (entry <= va < {"vec_u8_a": VEC_U8_A, "vec_u8_b": VEC_U8_B, "vec_t400": VEC_T400}[kind][1]):
                continue
            for raw, limit, start_read in cases:
                h = Harness(img)
                h.m.patches = patched
                try:
                    outcome, consumed, read = h.run(entry, raw, limit, start_read, elem=elem)
                    got = row(kind, raw, limit, start_read, outcome, consumed, read, h.events)
                except (X.Halt, X.EvidenceError) as exc:
                    got = ("halt", str(exc))
                if got not in reference:
                    changed += 1
        results.append({"va": "%#x" % va, "byte": "%#04x" % byte, "label": label, "changed_rows": changed})
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
    return results


def main():
    img = X.load_image()
    check_relocations(img)
    text, rows = generate(img)
    reference = set(rows)
    coverage = {}
    for name, (lo, hi) in (("vec_u8_a", VEC_U8_A), ("vec_u8_b", VEC_U8_B), ("vec_t400", VEC_T400),
                           ("u64_a", (U64_A, 0x5821335)), ("u64_b", (U64_B, 0x2CD7BA5))):
        starts = [row.va for row in X.decode_range(img, lo, hi)]
        missed = sorted(va for va in starts if va not in SEEN)
        coverage[name] = {"instructions": len(starts), "interpreted": len(starts) - len(missed),
                          "not_reached": ["%#x" % va for va in missed]}
    summary = {
        "target_sha256": X.SHA256,
        "bodies": {"vec_u8_a": "0x5824b60..0x5824c59", "vec_u8_b": "0x232bd60..0x232be87",
                   "vec_t400": "0x5824570..0x582483c"},
        "rows": len(rows),
        "rows_by_kind": {k: sum(1 for r in rows if r[0] == k) for k in sorted({r[0] for r in rows})},
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage,
        "mutants": mutants(img, reference),
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(rows))
        return 0
    if OUT.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from #115 container decoders; %d mutants detected" % (len(rows), len(summary["mutants"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
