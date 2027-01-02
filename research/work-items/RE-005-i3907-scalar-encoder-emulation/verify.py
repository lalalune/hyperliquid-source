#!/usr/bin/env python3
"""RE-005 #3907: the #115 scalar varint encoders interpreted on counting and byte-vector writers.

Bodies (FDE extents checked):
  0x5822850..0x5822904  u64 varint into the size-counting writer (counter at [rsi])
  0x5822b90..0x5822c44  usize varint into the size-counting writer (counter at [rsi])
  0x58220e0..0x5822157  u32 Encode into an encoder whose counter sits at [rdx+0x10]
  0x5822910..0x5822b90  u64 varint into a Vec<u8> {cap, ptr, len} at [rsi], with 0x5963a10 and 0x5963650

The counting rows cross every width and every counter position near u64::MAX, so each checked-add arm
either completes or reaches the overflow panic through GOT slot 0x64df520 with Location 0x64b0ef0. The
byte-vector rows start from every free-space count 0..10 so all four growth arms (marker, 2-, 4- and
8-byte payload, 0x5822a01..0x5822b8b) run; then each allocation request is refused in turn. The ELF is
read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py --write  # regenerate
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

OUT_TSV = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"

SIZE_U64, SIZE_USIZE, SIZE_U32 = 0x5822850, 0x5822B90, 0x58220E0
WRITE, GROW, FINISH = 0x5822910, 0x5963A10, 0x5963650
BODIES = {SIZE_U64: 0x5822904, SIZE_USIZE: 0x5822C44, SIZE_U32: 0x5822157,
          WRITE: 0x5822B90, GROW: 0x5963A9E, FINISH: 0x5963739}
MALLOC, REALLOC, FATAL, OVERFLOW = 0x6355830, 0x635A7A0, 0x141E264, 0x1681DA0
SLOTS = {0x64DF480: MALLOC, 0x64DF588: REALLOC, 0x64DF498: FATAL, 0x64DF520: OVERFLOW}
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0xF0000100
LOCATION = 0x64B0EF0
LOCATION_FILE = b"z_forks/bincode-fork/src/enc/write.rs"
OK = 8
M = (1 << 64) - 1

RESULT, CELL, ARG = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200, X.HEAP_BASE + 0x300
ARENA, USED = X.HEAP_BASE + 0x1000, 0x10000

VALUES = (0, 1, 250, 251, 252, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, M, 0x0123456789ABCDEF)
U32_VALUES = tuple(v for v in VALUES if v <= 0xFFFFFFFF)
COUNTERS = (0, 1, 1000, M - 9, M - 8, M - 5, M - 4, M - 3, M - 2, M - 1, M)
PREFILL = (0, 5)
FREE = tuple(range(11))


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(BODIES)
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.slots = {MALLOC: self.malloc, REALLOC: self.realloc, FATAL: self.fatal, MEMCPY: self.memcpy,
                      OVERFLOW: self.overflow}

    def begin(self, refuse):
        self.memory.reset(USED)
        self.requests, self.refuse, self.arena, self.sizes = [], refuse, ARENA, {}

    def take(self, size):
        self.requests.append(size)
        if len(self.requests) == self.refuse:
            return 0
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > X.HEAP_BASE + USED:
            raise X.Halt("hook arena exhausted")
        self.sizes[at] = size
        return at

    def malloc(self, m):
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        at = self.take(size)
        if at:
            m.memory.copy(at, old, min(self.sizes[old], size))
        m.regs[X.RAX] = at

    def memcpy(self, m):
        if m.regs[X.RDX]:
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def fatal(self, m):
        raise X.Panicked(("alloc", m.regs[X.RDI], m.regs[X.RSI]))

    def overflow(self, m):
        raise X.Panicked(("overflow", m.regs[X.RDI]))


def size_row(rig, entry, value, counter):
    rig.begin(0)
    mem = rig.memory
    if entry == SIZE_U32:
        mem.put_bytes(ARG, struct.pack("<I", value))
        mem.put_bytes(CELL, struct.pack("<QQQ", 0, 0, counter))
        args, at = {X.RDI: RESULT, X.RSI: ARG, X.RDX: CELL}, CELL + 0x10
    else:
        mem.put_bytes(CELL, struct.pack("<Q", counter))
        args, at = {X.RDI: RESULT, X.RSI: CELL, X.RDX: value}, CELL
    mem.put_bytes(RESULT, struct.pack("<Q", 0xA5A5A5A5A5A5A5A5))
    try:
        rig.run(entry, args)
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("size encoder returned an error word")
        outcome = "ok"
    except X.Panicked as stop:
        if stop.args[0] != ("overflow", LOCATION):
            raise X.Halt("unexpected panic %r" % (stop.args[0],))
        outcome = "overflow"
    return outcome, mem.read(at, 8)


def vec_row(rig, value, prefill, free, refuse):
    rig.begin(refuse)
    mem = rig.memory
    cap = prefill + free
    data = 1
    if cap:
        data, rig.arena = rig.arena, rig.arena + (cap + 31 & ~15)
        rig.sizes[data] = cap
        mem.put_bytes(data, bytes(0xA0 + i for i in range(prefill)))
    mem.put_bytes(CELL, struct.pack("<QQQ", cap, data, prefill))
    try:
        rig.run(WRITE, {X.RDI: RESULT, X.RSI: CELL, X.RDX: value})
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("writer returned an error word")
        outcome = "ok"
    except X.Panicked as stop:
        if stop.args[0] != ("alloc", 1, rig.requests[-1]):
            raise X.Halt("unexpected fatal arguments %r" % (stop.args[0],))
        outcome = "refused"
    cap_out, ptr, size = struct.unpack("<QQQ", mem.bytes_at(CELL, 24))
    return outcome, cap_out, size, mem.bytes_at(ptr, size) if size else b"", tuple(rig.requests)


NAMES = {SIZE_U64: "size_u64", SIZE_USIZE: "size_usize", SIZE_U32: "size_u32"}


def rows(rig):
    out = []
    for entry in (SIZE_U64, SIZE_USIZE, SIZE_U32):
        for value in (U32_VALUES if entry == SIZE_U32 else VALUES):
            for counter in COUNTERS:
                outcome, after = size_row(rig, entry, value, counter)
                out.append((NAMES[entry], value, counter, "-", 0, outcome, after, "-", "-", "-"))
    for value in VALUES:
        for prefill in PREFILL:
            for free in FREE:
                first = vec_row(rig, value, prefill, free, 0)
                for refuse in range(len(first[4]) + 1):
                    r = first if refuse == 0 else vec_row(rig, value, prefill, free, refuse)
                    out.append(("vec_u64", value, prefill, free, refuse, r[0], r[1], r[2], r[3].hex() or "-",
                                ",".join(map(str, r[4])) or "-"))
    return ["\t".join(map(str, r)) for r in out]


def render(lines):
    header = "fn\tvalue\tstart\tfree\trefuse\toutcome\tcount_or_cap\tlen\tbytes\trequests"
    for line in lines:
        if "\n" in line or "\r" in line or line.count("\t") != header.count("\t"):
            raise ValueError('render row does not match TSV header columns: %r' % (line,))
    return "\n".join([header, *lines]) + "\n"


def coverage(image, seen):
    result = {}
    for start, end in BODIES.items():
        starts = [row.va for row in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        result["%#x" % start] = {"instructions": len(starts), "interpreted": len(starts) - len(missed),
                                 "not_reached": ["%#x" % va for va in missed]}
    return result


# One-byte immediate edits; each must change rows.
MUTANTS = (
    (0x5822969, 0x01, 0x02, "0x5822910: reserve for the 2-byte payload when 2 or fewer bytes are free"),
    (0x58229E1, 0x07, 0x08, "0x5822910: reserve for the 8-byte payload when 8 or fewer bytes are free"),
    (0x582293E, 0x00, 0x01, "0x5822910: 3-byte threshold 0x10100 instead of 0x10000"),
    (0x5822C24, 0xF7, 0xF8, "0x5822b90: 9-byte overflow check at -8 instead of -9"),
    (0x58228E4, 0xF7, 0xF8, "0x5822850: 9-byte overflow check at -8 instead of -9"),
    (0x5822133, 0xFB, 0xFC, "0x58220e0: 5-byte overflow check at -4 instead of -5"),
    (0x58220E4, 0xFB, 0xFC, "0x58220e0: one-byte threshold 252 instead of 251"),
)


def check_location(image):
    rel = image.relative()
    blob = image.blob
    off = image.offset(LOCATION)
    length, line, col = struct.unpack_from("<QII", blob, off + 8)
    path = rel.get(LOCATION)
    if path is None or length != len(LOCATION_FILE) or (line, col) != (78, 9):
        raise X.EvidenceError("Location 0x64b0ef0 changed")
    if blob[image.offset(path):image.offset(path) + length] != LOCATION_FILE:
        raise X.EvidenceError("Location file name changed")
    return {"location": "%#x" % LOCATION, "file": LOCATION_FILE.decode(), "line": line, "column": col,
            "file_ptr": "%#x" % path}


def main():
    image = X.load_image()
    relative = image.relative()
    for slot, target in SLOTS.items():
        if relative.get(slot) != target:
            raise X.EvidenceError("slot %#x -> %#x" % (slot, relative.get(slot, 0)))
    kinds = {slot: kind for slot, kind, _, _ in image.relocations()}
    if kinds.get(MEMCPY_SLOT) != 6:
        raise X.EvidenceError("memcpy slot is not GLOB_DAT")
    for start, end in BODIES.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    location = check_location(image)
    rig = Rig(image)
    lines = rows(rig)
    text = render(lines)
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        if image.blob[image.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        mutant = Rig(image, {va: replacement})
        try:
            changed = sum(1 for line in rows(mutant) if line not in reference)
        except (X.Halt, X.EvidenceError) as exc:
            changed = "halt: %s" % exc
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        counts.setdefault(f[0], {}).setdefault(f[5], 0)
        counts[f[0]][f[5]] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "overflow_panic": location,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(image, rig.seen),
        "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT_TSV.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(lines))
        return 0
    if OUT_TSV.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from #115 0x5822850 0x5822b90 0x58220e0 0x5822910; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
