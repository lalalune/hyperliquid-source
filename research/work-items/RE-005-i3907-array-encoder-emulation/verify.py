#!/usr/bin/env python3
"""RE-005 #3907: the #115 array and u32 encoder leaves interpreted on counting and byte-vector writers.

Bodies (FDE extents checked). "inline" means the encoder holds the counter at +0x10; "ref" means +0x10
holds a pointer to the counter; "vec" means +0x10 holds a Vec<u8> {cap, ptr, len}.

  0x5822160..0x58221d7  u32 size, ref                       Location 0x64b0ef0
  0x58222e0..0x582236c  [u64; 4] size, ref, via 0x5822850   Location 0x64b0ef0
  0x58223d0..0x582245f  [u64; 4] size, inline, via 0x5822b90
  0x2788050..0x27880e7  [u64; 4] size, inline, via 0x29360e0 with byte order 0   Location 0x6440bd8
  0x29360e0..0x293617b  u64 varint size, counter at [rsi], value rcx, byte order dl
  0x58223a0..0x58223cb  [u8; 20] size, inline               Location 0x64b0ef0
  0x5822370..0x582239b  [u8; 32] size, inline               Location 0x64b0ef0
  0x27880f0..0x278811b  [u8; 32] size, inline               Location 0x643b688
  0x5822460..0x582248d  [u8; 32] size, ref                  Location 0x64b0ef0
  0x58221e0..0x5822256  [u8; 20] write, vec, growth 0x5963a10 / 0x5963650
  0x2787fd0..0x2788046  [u8; 20] write, vec, growth 0x231e050 / 0x231dc90
  0x5822260..0x58222d8  [u8; 32] write, vec, growth 0x5963a10 / 0x5963650
  0x2788120..0x2788198  [u8; 32] write, vec, growth 0x231e050 / 0x231dc90

Counting rows place the counter at every distance from u64::MAX that one of the encodings can reach, so
each checked add either completes or reaches the overflow panic through GOT slot 0x64df520. Vector rows
start from every free-space count 0..N+1 behind a prefill of 0 or 5 bytes; each row that allocates is
repeated with its first, second, ... request refused. The ELF is read as data after its SHA-256 check
(tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-array-encoder-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-array-encoder-emulation/verify.py --write  # regenerate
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

M = (1 << 64) - 1
OK = 8
LOC_A, LOC_B, LOC_C = 0x64B0EF0, 0x643B688, 0x6440BD8
LOCATION_FILE = b"z_forks/bincode-fork/src/enc/write.rs"

# name: (entry, kind, length, location)
SIZE = {
    "u32_size_ref": (0x5822160, "ref", None, LOC_A),
    "u64x4_size_ref": (0x58222E0, "ref", None, LOC_A),
    "u64x4_size": (0x58223D0, "inline", None, LOC_A),
    "u64x4_size_b": (0x2788050, "inline", None, LOC_C),
    "u8x20_size": (0x58223A0, "inline", 20, LOC_A),
    "u8x32_size": (0x5822370, "inline", 32, LOC_A),
    "u8x32_size_b": (0x27880F0, "inline", 32, LOC_B),
    "u8x32_size_ref": (0x5822460, "ref", 32, LOC_A),
}
ORDERED = 0x29360E0
VEC = {
    "u8x20_vec": (0x58221E0, 20),
    "u8x20_vec_b": (0x2787FD0, 20),
    "u8x32_vec": (0x5822260, 32),
    "u8x32_vec_b": (0x2788120, 32),
}
BODIES = {0x5822160: 0x58221D7, 0x58222E0: 0x582236C, 0x58223D0: 0x582245F, 0x2788050: 0x27880E7,
          0x29360E0: 0x293617B, 0x58223A0: 0x58223CB, 0x5822370: 0x582239B, 0x27880F0: 0x278811B,
          0x5822460: 0x582248D, 0x58221E0: 0x5822256, 0x2787FD0: 0x2788046, 0x5822260: 0x58222D8,
          0x2788120: 0x2788198,
          # callees already interpreted by earlier packets of this lane
          0x5822850: 0x5822904, 0x5822B90: 0x5822C44, 0x5963A10: 0x5963A9E, 0x5963650: 0x5963739,
          0x231E050: 0x231E0DE, 0x231DC90: 0x231DD79}
CALLEES = (0x5822850, 0x5822B90, 0x5963A10, 0x5963650, 0x231E050, 0x231DC90)
MALLOC, REALLOC, FATAL, OVERFLOW = 0x6355830, 0x635A7A0, 0x141E264, 0x1681DA0
SLOTS = {0x64DF480: MALLOC, 0x64DF588: REALLOC, 0x64DF498: FATAL, 0x64DF520: OVERFLOW}
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0xF0000100

RESULT, ENC, CELL, ARG = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200, X.HEAP_BASE + 0x280, X.HEAP_BASE + 0x300
ARENA, USED = X.HEAP_BASE + 0x1000, 0x10000

U32_VALUES = (0, 1, 250, 251, 252, 0xFFFF, 0x10000, 0xFFFFFFFF)
SCALAR_COUNTERS = (0, 1, 1000, M - 5, M - 4, M - 3, M - 2, M - 1, M)
ARRAYS = ((0, 0, 0, 0), (250, 251, 0xFFFF, 0x10000), (1, 0x10000, 251, M), (0xFFFFFFFF, 1 << 32, M, 1),
          (M, M, M, M))
ARRAY_COUNTERS = (0, 1000) + tuple(M - k for k in range(37))
U64_VALUES = (0, 250, 251, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, M)
U64_COUNTERS = (0, M - 9, M - 8, M - 5, M - 4, M - 3, M - 2, M - 1, M)
ORDERS = (0, 1)
PREFILL = (0, 5)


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


def finish(rig, entry, args, at):
    """Run entry; return (outcome, location or '-', counter at `at`)."""
    mem = rig.memory
    mem.put_bytes(RESULT, struct.pack("<Q", 0xA5A5A5A5A5A5A5A5))
    try:
        rig.run(entry, args)
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("size encoder returned an error word")
        outcome, location = "ok", "-"
    except X.Panicked as stop:
        if stop.args[0][0] != "overflow":
            raise X.Halt("unexpected panic %r" % (stop.args[0],))
        outcome, location = "overflow", "%#x" % stop.args[0][1]
    return outcome, location, mem.read(at, 8)


def size_row(rig, name, value, counter):
    entry, kind, _, _ = SIZE[name]
    rig.begin(0)
    mem = rig.memory
    if name == "u32_size_ref":
        mem.put_bytes(ARG, struct.pack("<I", value))
    elif name.startswith("u64x4"):
        mem.put_bytes(ARG, struct.pack("<4Q", *value))
    else:
        mem.put_bytes(ARG, bytes(0x10 + i for i in range(SIZE[name][2])))
    if kind == "ref":
        mem.put_bytes(ENC, struct.pack("<QQQ", 0, 0, CELL))
        mem.put_bytes(CELL, struct.pack("<Q", counter))
        at = CELL
    else:
        mem.put_bytes(ENC, struct.pack("<QQQ", 0, 0, counter))
        at = ENC + 0x10
    return finish(rig, entry, {X.RDI: RESULT, X.RSI: ARG, X.RDX: ENC}, at)


def ordered_row(rig, value, order, counter):
    rig.begin(0)
    rig.memory.put_bytes(CELL, struct.pack("<Q", counter))
    return finish(rig, ORDERED, {X.RDI: RESULT, X.RSI: CELL, X.RDX: order, X.RCX: value}, CELL)


def vec_row(rig, name, prefill, free, refuse):
    entry, length = VEC[name]
    rig.begin(refuse)
    mem = rig.memory
    cap = prefill + free
    data = 1
    if cap:
        data, rig.arena = rig.arena, rig.arena + (cap + 31 & ~15)
        rig.sizes[data] = cap
        mem.put_bytes(data, bytes(0xA0 + i for i in range(prefill)))
    mem.put_bytes(ARG, bytes(0x10 + i for i in range(length)))
    mem.put_bytes(ENC, struct.pack("<QQQQQ", 0, 0, cap, data, prefill))
    mem.put_bytes(RESULT, struct.pack("<Q", 0xA5A5A5A5A5A5A5A5))
    try:
        rig.run(entry, {X.RDI: RESULT, X.RSI: ARG, X.RDX: ENC})
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("writer returned an error word")
        outcome = "ok"
    except X.Panicked as stop:
        if stop.args[0] != ("alloc", 1, rig.requests[-1]):
            raise X.Halt("unexpected fatal arguments %r" % (stop.args[0],))
        outcome = "refused"
    cap_out, ptr, size = struct.unpack("<QQQ", mem.bytes_at(ENC + 0x10, 24))
    return outcome, cap_out, size, mem.bytes_at(ptr, size) if size else b"", tuple(rig.requests)


def rows(rig):
    out = []
    for name, (entry, kind, length, _) in SIZE.items():
        if name == "u32_size_ref":
            inputs, counters = U32_VALUES, SCALAR_COUNTERS
        elif name.startswith("u64x4"):
            inputs, counters = ARRAYS, ARRAY_COUNTERS
        else:
            inputs = ("-",)
            counters = (0, 1000, M - length - 1, M - length, M - length + 1, M - 1, M)
        for value in inputs:
            for counter in counters:
                outcome, location, after = size_row(rig, name, value, counter)
                shown = ",".join(map(str, value)) if isinstance(value, tuple) else value
                out.append((name, shown, "-", counter, "-", "-", outcome, location, after, "-", "-", "-"))
    for value in U64_VALUES:
        for order in ORDERS:
            for counter in U64_COUNTERS:
                outcome, location, after = ordered_row(rig, value, order, counter)
                out.append(("u64_size_ord", value, order, counter, "-", "-", outcome, location, after,
                            "-", "-", "-"))
    for name, (_, length) in VEC.items():
        for prefill in PREFILL:
            for free in range(length + 2):
                first = vec_row(rig, name, prefill, free, 0)
                for refuse in range(len(first[4]) + 1):
                    r = first if refuse == 0 else vec_row(rig, name, prefill, free, refuse)
                    out.append((name, "-", "-", prefill, free, refuse, r[0], "-", r[1], r[2],
                                r[3].hex() or "-", ",".join(map(str, r[4])) or "-"))
    return ["\t".join(map(str, r)) for r in out]


HEADER = "fn\tinput\torder\tstart\tfree\trefuse\toutcome\tlocation\tcount_or_cap\tlen\tbytes\trequests"


def render(lines):
    return "\n".join([HEADER, *lines]) + "\n"


def coverage(image, seen):
    result = {}
    for start, end in BODIES.items():
        starts = [row.va for row in X.decode_range(image, start, end)]
        if len(set(starts)) != len(starts) or end <= start:
            raise ValueError("bad instruction range %#x..%#x" % (start, end))
        missed = [va for va in starts if va not in seen]
        result["%#x" % start] = {"instructions": len(starts), "interpreted": len(starts) - len(missed),
                                 "not_reached": ["%#x" % va for va in missed]}
    return result


# One-byte immediate edits; each must change rows.
MUTANTS = (
    (0x5822169, 0xFB, 0xFC, "0x5822160: one-byte threshold 252 instead of 251"),
    (0x58221B4, 0xFB, 0xFC, "0x5822160: 5-byte overflow check at -4 instead of -5"),
    (0x582230A, 0x08, 0x10, "0x58222e0: second element read from +0x10 instead of +8"),
    (0x5822377, 0xE0, 0xE1, "0x5822370: [u8; 32] overflow check at -31 instead of -32"),
    (0x27880F7, 0xE0, 0xE1, "0x27880f0: [u8; 32] overflow check at -31 instead of -32"),
    (0x58223A7, 0xEC, 0xED, "0x58223a0: [u8; 20] overflow check at -19 instead of -20"),
    (0x582246A, 0xE0, 0xE1, "0x5822460: [u8; 32] overflow check at -31 instead of -32"),
    (0x293615C, 0xF7, 0xF8, "0x29360e0: 9-byte overflow check at -8 instead of -9"),
    (0x58221F6, 0x13, 0x14, "0x58221e0: grow only when 20 or fewer bytes are free"),
    (0x2787FE6, 0x13, 0x12, "0x2787fd0: grow when 18 or fewer bytes are free"),
    (0x5822279, 0x1F, 0x20, "0x5822260: grow only when 32 or fewer bytes are free"),
    (0x2788139, 0x1F, 0x1E, "0x2788120: grow when 30 or fewer bytes are free"),
    (0x5822427, 0x18, 0x10, "0x58223d0: fourth element read from +0x10 instead of +0x18"),
    (0x27880AD, 0x18, 0x10, "0x2788050: fourth element read from +0x10 instead of +0x18"),
)


def check_location(image, location):
    rel = image.relative()
    blob = image.blob
    off = image.offset(location)
    length, line, col = struct.unpack_from("<QII", blob, off + 8)
    path = rel.get(location)
    if path is None or length != len(LOCATION_FILE) or (line, col) != (78, 9):
        raise X.EvidenceError("Location %#x changed" % location)
    if blob[image.offset(path):image.offset(path) + length] != LOCATION_FILE:
        raise X.EvidenceError("Location file name changed at %#x" % location)
    return {"file": LOCATION_FILE.decode(), "line": line, "column": col, "file_ptr": "%#x" % path}


def check_rows(lines):
    """Each overflow row must name the Location its body loads into rdi."""
    expected = {name: "%#x" % loc for name, (_, _, _, loc) in SIZE.items()}
    expected["u64_size_ord"] = "%#x" % LOC_C
    for line in lines:
        f = line.split("\t")
        if f[6] == "overflow" and f[7] != expected[f[0]]:
            raise X.EvidenceError("row %s panicked at %s, expected %s" % (f[0], f[7], expected[f[0]]))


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
    locations = {"%#x" % loc: check_location(image, loc) for loc in (LOC_A, LOC_B, LOC_C)}
    rig = Rig(image)
    lines = rows(rig)
    check_rows(lines)
    text = render(lines)
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        if image.blob[image.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        mutant = Rig(image, {va: replacement})
        try:
            changed = sum(1 for line in rows(mutant) if line not in reference)
        except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
            changed = "halt: %s" % (exc,)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        counts.setdefault(f[0], {}).setdefault(f[6], 0)
        counts[f[0]][f[6]] += 1
    cov = coverage(image, rig.seen)
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "overflow_locations": locations,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": cov,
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
    leaves = [k for k in cov if int(k, 16) not in CALLEES]
    full = sum(1 for k in leaves if not cov[k]["not_reached"])
    print("OK: %d rows from 13 #115 encoder bodies (%d fully interpreted); %d target mutants detected"
          % (len(lines), full, len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
