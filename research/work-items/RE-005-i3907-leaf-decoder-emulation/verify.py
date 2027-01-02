#!/usr/bin/env python3
"""RE-005 #3907: the 12 #115 decoder leaves of the codec closure interpreted on crafted slices.

Bodies (FDE extents checked). Each takes the result in rdi and a DecoderImpl<SliceReader> in rsi:
{limit tag u32 at +0, limit at +8, slice ptr at +0x10, slice len at +0x18, bytes_read at +0x20}.

  u8_a      0x232b1b0..0x232b209    u8
  u8_b      0x2cd7960..0x2cd79b9    u8
  u32_a     0x5821150..0x5821243    u32 varint, slow path via GOT 0x64e7f70 -> 0x5822490
  u32_b     0x2cd79c0..0x2cd7ab3    u32 varint, same slow path
  u64_a     0x5821250..0x5821335    u64 varint, slow path via GOT 0x64e6c38 -> 0x58225c0
  u64_b     0x2cd7ac0..0x2cd7ba5    u64 varint, same slow path
  usize_a   0x5821340..0x5821425    usize varint, slow path via GOT 0x64e7f80 -> 0x5822710
  usize_b   0x2cd7bb0..0x2cd7c95    usize varint, same slow path
  u8x20     0x2cd7d20..0x2cd7d86    [u8; 20]
  u8x32_a   0x5821430..0x58214a3    [u8; 32]
  u8x32_b   0x2cd7ca0..0x2cd7d13    [u8; 32]
  u8x2048   0x58214b0..0x582153d    [u8; 2048], copy via memcpy (GLOB_DAT 0x64df508)

The invalid-integer helper 0x5822700 (GOT 0x64e7f78, 0x64e6c40, 0x64e7f88) and the three slow readers run as
target code too. Each varint encoding is cut at every byte and padded across the fast-path threshold;
each body also runs under a byte limit below, at and above its charge, and with bytes_read near
u64::MAX. Every row records the result, the slice cursor (consumed) and the stored budget (bytes_read).
The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-leaf-decoder-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-leaf-decoder-emulation/verify.py --write  # regenerate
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
# name: (start, end, kind, charge)
LEAVES = {
    "u8_a": (0x232B1B0, 0x232B209, "u8", 1),
    "u8_b": (0x2CD7960, 0x2CD79B9, "u8", 1),
    "u32_a": (0x5821150, 0x5821243, "u32", 4),
    "u32_b": (0x2CD79C0, 0x2CD7AB3, "u32", 4),
    "u64_a": (0x5821250, 0x5821335, "u64", 8),
    "u64_b": (0x2CD7AC0, 0x2CD7BA5, "u64", 8),
    "usize_a": (0x5821340, 0x5821425, "usize", 8),
    "usize_b": (0x2CD7BB0, 0x2CD7C95, "usize", 8),
    "u8x20": (0x2CD7D20, 0x2CD7D86, "arr_inline", 20),
    "u8x32_a": (0x5821430, 0x58214A3, "arr_tagged", 32),
    "u8x32_b": (0x2CD7CA0, 0x2CD7D13, "arr_tagged", 32),
    "u8x2048": (0x58214B0, 0x582153D, "arr_tagged", 2048),
}
HELPERS = {0x5822490: 0x58225B5, 0x58225C0: 0x58226FC, 0x5822710: 0x582284C, 0x5822700: 0x582270E}
GOT = {0x64E7F70: 0x5822490, 0x64E6C38: 0x58225C0, 0x64E7F80: 0x5822710,
       0x64E7F78: 0x5822700, 0x64E6C40: 0x5822700, 0x64E7F88: 0x5822700}
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0xF0000100
TAG_OK = 0x12

RESULT = X.HEAP_BASE + 0x100
DEC = X.HEAP_BASE + 0x80
INPUT = X.HEAP_BASE + 0x2000
SEEN = set()


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset([v[0] for v in LEAVES.values()] + list(HELPERS))
        self.memory.statics.update(GOT)
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.slots = {MEMCPY: self.memcpy}

    def memcpy(self, m):
        if m.regs[X.RDX]:
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]


def error_text(res, base):
    tag = res[base]
    if tag == 0:
        return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, base + 8)[0]
    if tag == 2:
        return "LimitExceeded"
    if tag == 3:
        return "InvalidIntegerType(%d,%d)" % (res[base + 1], res[base + 2])
    raise X.Halt("unexpected error tag %d" % tag)


def parse(kind, length, res):
    if kind in ("arr_inline", "arr_tagged") and not 0 <= length <= len(res) - 1:
        raise ValueError('array length %r exceeds result buffer %d' % (length, len(res)))
    if kind in ("u8", "u32", "u64", "usize", "arr_inline"):
        if res[0] != TAG_OK:
            return "err", error_text(res, 0)
        if kind == "u8":
            return "ok", str(res[1])
        if kind == "u32":
            return "ok", str(struct.unpack_from("<I", res, 4)[0])
        if kind == "arr_inline":
            return "ok", res[1:1 + length].hex()
        return "ok", str(struct.unpack_from("<Q", res, 8)[0])
    # arr_tagged: Result<[u8; N], DecodeError> with a 0/1 tag and the error at +8
    if res[0] == 0:
        return "ok", res[1:1 + length].hex()
    if res[0] != 1:
        raise X.Halt("unexpected array result tag %d" % res[0])
    return "err", error_text(res, 8)


def run(rig, name, raw, limit, start):
    entry, _, kind, length = LEAVES[name]
    rig.memory.reset(0x8000)
    mem = rig.memory
    mem.put_bytes(RESULT, b"\x5a" * (length + 0x20))
    if raw:
        mem.put_bytes(INPUT, raw)
    mem.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), start))
    try:
        rig.run(entry, {X.RDI: RESULT, X.RSI: DEC})
    finally:
        SEEN.update(rig.seen)
    status, output = parse(kind, length, mem.bytes_at(RESULT, length + 0x20))
    _, _, ptr, left, read = struct.unpack("<QQQQQ", mem.bytes_at(DEC, 40))
    consumed = len(raw) - left
    if ptr != INPUT + consumed:
        raise X.Halt("cursor pointer and length disagree")
    return status, output, consumed, read


def varint_encodings(kind):
    """Canonical, noncanonical and invalid encodings."""
    out = [b"\x00", b"\x07", b"\xfa", b"\xfb\xfb\x00", b"\xfb\x34\x12", b"\xfb\xff\xff",
           b"\xfc\x00\x00\x01\x00", b"\xfc\x78\x56\x34\x12", b"\xfc\xff\xff\xff\xff",
           b"\xfb\x05\x00", b"\xfc\x05\x00\x00\x00",                       # noncanonical small values
           b"\xfd\x00\x00\x00\x00\x01\x00\x00\x00", b"\xfd" + b"\xff" * 8,
           b"\xfd\x05" + bytes(7),                                         # noncanonical 8-byte
           b"\xfe" + bytes(16), b"\xff" + bytes(8)]
    return out


def cases(name):
    _, _, kind, length = LEAVES[name]
    rows = []
    if kind in ("u32", "u64", "usize"):
        for enc in varint_encodings(kind):
            for cut in range(len(enc)):
                rows.append((enc[:cut], None, 0))
            for pad in range(0, 10):
                rows.append((enc + bytes(range(0xA0, 0xA0 + pad)), None, 0))
        probe = b"\xfb\x34\x12" + bytes(9)
        short = b"\xfb\x34"
        for raw in (probe, short):
            for limit, start in ((length - 1, 0), (length, 0), (length + 1, 0), (100, 100 - length),
                                 (100, 101 - length), (M, M - length), (M, M - length + 1), (M, M), (0, 0)):
                rows.append((raw, limit, start))
    elif kind == "u8":
        for raw in (b"", b"\x00", b"\xff", b"\x80\x01"):
            rows.append((raw, None, 0))
        for raw in (b"\x42", b""):
            for limit, start in ((0, 0), (1, 0), (2, 0), (10, 9), (10, 10), (M, M - 1), (M, M), (M, M - 2)):
                rows.append((raw, limit, start))
    else:
        body = bytes((0x10 + i) & 0xFF for i in range(length + 1))
        for have in sorted({0, 1, length - 1, length, length + 1}):
            rows.append((body[:have], None, 0))
        for raw in (body[:length], body[:length - 1]):
            for limit, start in ((length - 1, 0), (length, 0), (length + 1, 0), (M, M - length),
                                 (M, M - length + 1), (M, M), (0, 0)):
                rows.append((raw, limit, start))
    return rows


HEADER = "kind\tinput\tlimit\tstart_read\tstatus\toutput\tconsumed\tbytes_read"


def generate(rig):
    lines = []
    for name in LEAVES:
        for raw, limit, start in cases(name):
            status, output, consumed, read = run(rig, name, raw, limit, start)
            lines.append("\t".join((name, raw.hex() or "-", "-" if limit is None else str(limit), str(start),
                                    status, output, str(consumed), str(read))))
    return lines


# One-byte edits; each must change rows.
MUTANTS = (
    (0x232B1D1, 0x73, 0x77, "u8_a: limit compare jae -> ja"),
    (0x2CD79B7, 0x02, 0x03, "u8_b: LimitExceeded tag 2 -> 3"),
    (0x58211A0 + 2, 0x03, 0x02, "u32_a: jump-table bound 3 -> 2"),
    (0x2CD79F0, 0x04, 0x05, "u32_b: fast path needs more than 5 bytes"),
    (0x2CD7ACD, 0xF7, 0xF8, "u64_b: budget overflow check at -8"),
    (0x58212A1 + 2, 0x03, 0x02, "u64_a: jump-table bound 3 -> 2"),
    (0x2CD7C69, 0x05, 0x04, "usize_b: InvalidIntegerType expected 5 -> 4"),
    (0x2CD7D4E, 0x13, 0x14, "u8x20: short-input threshold 19 -> 20"),
    (0x2CD7CAF, 0xDF, 0xE0, "u8x32_b: budget overflow check at -32"),
    (0x5821463, 0x1F, 0x1E, "u8x32_a: short-input threshold 31 -> 30"),
    (0x58214D7, 0x76, 0x72, "u8x2048: limit compare jbe -> jb"),
)


def coverage(image, seen):
    out = {}
    for name, (start, end, _, _) in LEAVES.items():
        starts = [r.va for r in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        out[name] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts),
                     "interpreted": len(starts) - len(missed), "not_reached": ["%#x" % va for va in missed]}
    for start, end in HELPERS.items():
        starts = [r.va for r in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        out["%#x" % start] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts),
                              "interpreted": len(starts) - len(missed), "not_reached": ["%#x" % va for va in missed]}
    return out


def main():
    image = X.load_image()
    rel = image.relative()
    for slot, target in GOT.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    kinds = {slot: kind for slot, kind, _, _ in image.relocations()}
    if kinds.get(MEMCPY_SLOT) != 6:
        raise X.EvidenceError("memcpy slot is not GLOB_DAT")
    for name, (start, end, _, _) in LEAVES.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed for %s" % name)
    for start, end in HELPERS.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    rig = Rig(image)
    lines = generate(rig)
    seen = frozenset(SEEN)  # coverage of the unmodified target only
    text = "\n".join([HEADER, *lines]) + "\n"
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        if image.blob[image.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        mutant = Rig(image, {va: replacement})
        changed = 0
        for line in generate_safe(mutant):
            if line not in reference:
                changed += 1
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = f[5].split("(")[0] if f[4] == "err" else "ok"
        counts.setdefault(f[0], {}).setdefault(key, 0)
        counts[f[0]][key] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(image, seen),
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
    full = sum(1 for k in LEAVES if summary["coverage"][k]["not_reached"] == [])
    print("OK: %d rows from 12 #115 decoder leaves (%d fully interpreted); %d target mutants detected"
          % (len(lines), full, len(controls)))
    return 0


def generate_safe(rig):
    """Rows of a mutated target; a halted row counts as changed."""
    out = []
    for name in LEAVES:
        for raw, limit, start in cases(name):
            try:
                status, output, consumed, read = run(rig, name, raw, limit, start)
                out.append("\t".join((name, raw.hex() or "-", "-" if limit is None else str(limit), str(start),
                                      status, output, str(consumed), str(read))))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                out.append("halt\t%s" % exc)
    return out


if __name__ == "__main__":
    raise SystemExit(main())
