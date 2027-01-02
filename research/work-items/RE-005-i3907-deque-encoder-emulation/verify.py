#!/usr/bin/env python3
"""RE-005 #3907: the #115 ring-buffer sequence encoder 0x5826dc0 interpreted into a real byte vector.

0x5826dc0..0x5826f41 writes a VecDeque of 32-byte elements, each a 20-byte array at +0 and a u64 at +0x18,
through the bincode-fork Vec<u8> writer: the logical length with 0x5822910, then per element the 20 bytes
(reserve 20 through 0x5963a10) and the u64 with 0x5822910. The encoder, the u64 writer 0x5822910, the
growth helper 0x5963a10 and the allocation adapter 0x5963650 are interpreted with tools/x86_115.py (the
ELF is read as data after its SHA-256 check and never executed). malloc, realloc and memcpy are served by a
recorded bump arena; the n-th allocation request can be refused, which reaches the non-returning handler
0x141e264. Each row fixes the output bytes, the final vector capacity and length, and every allocation size.

    python3 research/work-items/RE-005-i3907-deque-encoder-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-deque-encoder-emulation/verify.py --write  # regenerate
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

ENCODE, WRITE, GROW, FINISH = 0x5826DC0, 0x5822910, 0x5963A10, 0x5963650
BODIES = {ENCODE: 0x5826F41, WRITE: 0x5822B90, GROW: 0x5963A9E, FINISH: 0x5963739}
MALLOC, REALLOC, FATAL = 0x6355830, 0x635A7A0, 0x141E264
SLOTS = {0x64DF480: MALLOC, 0x64DF588: REALLOC, 0x64DF498: FATAL}
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0xF0000100
OK = 8

RESULT, ENC, DEQ = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200, X.HEAP_BASE + 0x300
ELEMS, ARENA, USED = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x4000, 0x10000

VALUES = (0, 1, 250, 251, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, (1 << 64) - 1, 0x0123456789ABCDEF)
DEQUE_CAPS = (0, 1, 2, 3, 5, 8)
WRITER_CAPS = (0, 1, 8, 20, 21, 29, 30, 64)


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(BODIES)
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.slots = {MALLOC: self.malloc, REALLOC: self.realloc, FATAL: self.fatal, MEMCPY: self.memcpy}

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
        raise X.Panicked((m.regs[X.RDI], m.regs[X.RSI]))


def element(i):
    """Logical element i: a 20-byte array and a u64, the same on both sides."""
    if i < 0:
        raise ValueError("element index out of range: %r" % (i,))
    return bytes((0x11 * i + k) & 0xFF for k in range(20)), VALUES[i % len(VALUES)]


def run(rig, deque_cap, head, length, writer_cap, refuse):
    rig.begin(refuse)
    mem = rig.memory
    for i in range(length):
        addr, value = element(i)
        slot = ELEMS + 32 * ((head + i) % deque_cap)
        mem.put_bytes(slot, addr + b"\xa5" * 4 + struct.pack("<Q", value))
    # the deque header {cap, ptr, head, len}; the dangling pointer is 8 for an empty buffer
    mem.put_bytes(DEQ, struct.pack("<QQQQ", deque_cap, ELEMS if deque_cap else 8, head, length))
    data = 1
    if writer_cap:
        data, rig.arena = rig.arena, rig.arena + (writer_cap + 31 & ~15)
        rig.sizes[data] = writer_cap
    # encoder: the Vec<u8> writer sits at +0x10 {cap, ptr, len}
    mem.put_bytes(ENC, struct.pack("<QQQQQ", 0, 0, writer_cap, data, 0))
    try:
        rig.run(ENCODE, {X.RDI: RESULT, X.RSI: DEQ, X.RDX: ENC})
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("encoder returned an error word")
        outcome = "ok"
    except X.Panicked as stop:
        if stop.args[0] != (1, rig.requests[-1]):
            raise X.Halt("unexpected fatal arguments %r" % (stop.args[0],))
        outcome = "refused"
    cap, ptr, size = struct.unpack("<QQQ", mem.bytes_at(ENC + 0x10, 24))
    return outcome, cap, size, mem.bytes_at(ptr, size) if size else b"", tuple(rig.requests)


def layouts():
    for deque_cap in DEQUE_CAPS:
        for head in range(max(deque_cap, 1)):
            for length in range(deque_cap + 1):
                yield deque_cap, head, length


def rows(rig):
    out = []
    for deque_cap, head, length in layouts():
        for writer_cap in WRITER_CAPS:
            outcome, cap, size, data, requests = run(rig, deque_cap, head, length, writer_cap, 0)
            out.append((deque_cap, head, length, writer_cap, 0, outcome, cap, size, data.hex() or "-",
                        ",".join(map(str, requests)) or "-"))
            if (deque_cap, writer_cap) in ((5, 0), (5, 21), (8, 8)) and length == deque_cap:
                for refuse in range(1, len(requests) + 1):
                    r = run(rig, deque_cap, head, length, writer_cap, refuse)
                    out.append((deque_cap, head, length, writer_cap, refuse, r[0], r[1], r[2], r[3].hex() or "-",
                                ",".join(map(str, r[4])) or "-"))
    return ["\t".join(map(str, r)) for r in out]


def render(lines):
    header = "deque_cap\thead\tlen\twriter_cap\trefuse\toutcome\tcap\tsize\tbytes\trequests"
    return "\n".join([header, *lines]) + "\n"


def coverage(image, seen):
    result = {}
    for start, end in BODIES.items():
        starts = [row.va for row in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        result["%#x" % start] = {"instructions": len(starts), "interpreted": len(starts) - len(missed),
                                 "not_reached": ["%#x" % va for va in missed]}
    return result


MUTANTS = (
    (0x5826EA3, 0x13, 0x14, "reserve when 20 or fewer bytes are free instead of fewer than 20"),
    (0x5826EDE, 0x20, 0x18, "element stride 0x18 instead of 0x20"),
    (0x5826E0A + 2, 0x43, 0x42, "cmovae -> cmovb in the head wrap"),
)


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
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "rows_refused": sum(1 for line in lines if "\trefused\t" in line),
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
    print("OK: %d rows from #115 0x5826dc0; %d target mutants detected" % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
