#!/usr/bin/env python3
"""RE-005 #3907: the two #115 signed 64-bit varint readers interpreted on crafted slices.

Bodies (FDE extents checked). Each takes the result in rdi, a SliceReader {ptr, len} in rsi and the
endian byte in dl (0 = little, any other value = big):

  i64_a  0x2935ae0..0x2935c45   fast path for more than 8 bytes, else GOT 0x64e6c38 -> 0x58225c0
  i64_b  0x5659e00..0x5659f65   second copy, same GOT slots

The shared slow reader 0x58225c0 and the invalid-integer helper 0x5822700 (GOT 0x64e6c40 from the
readers, 0x64e7f78 from the slow reader) run as target code too. Every encoding (canonical ZigZag
values at each width boundary, noncanonical widths, markers 254 and 255) is cut at every byte and padded
across the fast-path threshold, under endian bytes 0, 1 and 0x80. Each row records the result and the
slice cursor; these readers do not touch a byte budget (their callers charge it).
The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-signed-reader-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-signed-reader-emulation/verify.py --write  # regenerate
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

READERS = {"i64_a": (0x2935AE0, 0x2935C45), "i64_b": (0x5659E00, 0x5659F65)}
COPY_DELTA = 0x5659E00 - 0x2935AE0
HELPERS = {0x58225C0: 0x58226FC, 0x5822700: 0x582270E}
GOT = {0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F78: 0x5822700}
TAG_OK = 0x12
ENDIANS = (0, 1, 0x80)

RESULT = X.HEAP_BASE + 0x100
READER = X.HEAP_BASE + 0x80
INPUT = X.HEAP_BASE + 0x2000
SEEN = set()


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset([v[0] for v in READERS.values()] + list(HELPERS))
        self.memory.statics.update(GOT)
        self.slots = {}


def error_text(res):
    tag = res[0]
    if tag == 0:
        return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, 8)[0]
    if tag == 3:
        return "InvalidIntegerType(%d,%d)" % (res[1], res[2])
    raise X.Halt("unexpected error tag %d" % tag)


def run(rig, name, raw, endian):
    entry, _ = READERS[name]
    rig.memory.reset(0x4000)
    mem = rig.memory
    mem.put_bytes(RESULT, b"\x5a" * 0x20)
    if raw:
        mem.put_bytes(INPUT, raw)
    mem.put_bytes(READER, struct.pack("<QQ", INPUT, len(raw)))
    try:
        rig.run(entry, {X.RDI: RESULT, X.RSI: READER, X.RDX: endian})
    finally:
        SEEN.update(rig.seen)
    res = mem.bytes_at(RESULT, 0x20)
    if res[0] == TAG_OK:
        status, output = "ok", str(struct.unpack_from("<q", res, 8)[0])
    else:
        status, output = "err", error_text(res)
    ptr, left = struct.unpack("<QQ", mem.bytes_at(READER, 16))
    consumed = len(raw) - left
    if ptr != INPUT + consumed:
        raise X.Halt("cursor pointer and length disagree")
    return status, output, consumed


def zigzag(v):
    if not -(1 << 63) <= v < (1 << 63):
        raise ValueError('zigzag value out of i64 range: %r' % (v,))
    return ((v << 1) ^ (v >> 63)) & ((1 << 64) - 1)


def payload(n, width, big):
    return n.to_bytes(width, "big" if big else "little")


def encodings(endian):
    big = endian != 0
    out = []
    values = (0, -1, 1, 124, -125, 125, -126, 32767, -32768, 32768, -32769,
              2**31 - 1, -2**31, 2**31, -2**31 - 1, 2**63 - 1, -2**63, 0x123456789A, -0x123456789A)
    for v in values:
        z = zigzag(v)
        if z < 251:
            out.append(bytes([z]))
        elif z < 1 << 16:
            out.append(b"\xfb" + payload(z, 2, big))
        elif z < 1 << 32:
            out.append(b"\xfc" + payload(z, 4, big))
        else:
            out.append(b"\xfd" + payload(z, 8, big))
    # noncanonical widths for small values, and the two rejected markers
    out += [b"\xfb" + payload(3, 2, big), b"\xfc" + payload(4, 4, big), b"\xfd" + payload(5, 8, big),
            b"\xfb\x01\x02", b"\xfc\x01\x02\x03\x04", b"\xfd\x01\x02\x03\x04\x05\x06\x07\x08",
            b"\xfe" + bytes(16), b"\xff" + bytes(8)]
    return out


def cases():
    rows = []
    for endian in ENDIANS:
        seen = set()
        for enc in encodings(endian):
            for cut in range(len(enc)):
                raw = enc[:cut]
                if (raw, endian) not in seen:
                    seen.add((raw, endian))
                    rows.append((raw, endian))
            for pad in range(0, 10):
                raw = enc + bytes(range(0xA0, 0xA0 + pad))
                if (raw, endian) not in seen:
                    seen.add((raw, endian))
                    rows.append((raw, endian))
    return rows


HEADER = "kind\tendian\tinput\tstatus\toutput\tconsumed"


def generate(rig, safe=False):
    lines = []
    for name in READERS:
        for raw, endian in cases():
            try:
                status, output, consumed = run(rig, name, raw, endian)
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s" % exc)
                continue
            lines.append("\t".join((name, str(endian), raw.hex() or "-", status, output, str(consumed))))
    return lines


# One-byte edits of reader A and the same edit of copy B; each must change rows.
MUTANTS_A = (
    (0x2935AEF, 0x08, 0x09, "fast path needs more than 9 bytes"),
    (0x2935B3D, 0x44, 0x45, "two-byte payload: cmove -> cmovne (byte order inverted)"),
    (0x2935B8A, 0x01, 0x03, "ZigZag sign bit mask 1 -> 3"),
    (0x2935BB7, 0x02, 0x03, "fast rejection expected U32 -> U64"),
    (0x2935BCE, 0x0C, 0x04, "marker 255 found Reserved -> U128"),
    (0x2935BFC, 0x06, 0x07, "slow-path signed remap +6 -> +7"),
    (0x2935B92, 0x12, 0x11, "Ok tag 0x12 -> 0x11"),
)


def coverage(image, seen):
    out = {}
    for name, (start, end) in [*READERS.items(), *(("%#x" % s, (s, e)) for s, e in HELPERS.items())]:
        starts = [r.va for r in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        out[name] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts),
                     "interpreted": len(starts) - len(missed), "not_reached": ["%#x" % va for va in missed]}
    return out


def main():
    image = X.load_image()
    rel = image.relative()
    for slot, target in GOT.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    for start, end in [*READERS.values(), *HELPERS.items()]:
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    rig = Rig(image)
    lines = generate(rig)
    seen = frozenset(SEEN)
    text = "\n".join([HEADER, *lines]) + "\n"
    by_reader = {}
    for line in lines:
        f = line.split("\t")
        by_reader.setdefault(f[0], []).append("\t".join(f[1:]))
    if by_reader["i64_a"] != by_reader["i64_b"]:
        raise X.EvidenceError("the two reader copies disagree")
    reference = set(lines)
    controls = []
    mutants = []
    for va, original, replacement, label in MUTANTS_A:
        mutants.append((va, original, replacement, "i64_a: " + label))
        mutants.append((va + COPY_DELTA, original, replacement, "i64_b: " + label))
    for va, original, replacement, label in mutants:
        if image.blob[image.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        changed = sum(1 for line in generate(Rig(image, {va: replacement}), safe=True) if line not in reference)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = f[4].split("(")[0] if f[3] == "err" else "ok"
        counts.setdefault(f[0], {}).setdefault(key, 0)
        counts[f[0]][key] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "copies_agree": True,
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
    full = sum(1 for k in summary["coverage"] if summary["coverage"][k]["not_reached"] == [])
    print("OK: %d rows from the two #115 signed readers (copies agree; %d of 4 bodies fully interpreted); "
          "%d target mutants detected" % (len(lines), full, len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
