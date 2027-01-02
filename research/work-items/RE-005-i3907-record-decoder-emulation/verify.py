#!/usr/bin/env python3
"""RE-005 #3907: five #115 record decoders of the codec closure interpreted on inputs cut at every byte.

Records (FDE extents checked). Each takes the result in rdi and a DecoderImpl<SliceReader> in rsi:
{limit tag u32 at +0, limit at +8, slice ptr at +0x10, slice len at +0x18, bytes_read at +0x20}.

  addr_u64      0x29356c0..0x29357a4   [u8; 20], u64
  addr_sig_a    0x2455370..0x245551c   [u8; 20], signature
  addr_sig_b    0x24e80f0..0x24e829c   [u8; 20], signature (same instructions as addr_sig_a)
  addr_sig_c    0x29357b0..0x293595c   [u8; 20], signature (same instructions as addr_sig_a)
  addr_u64_sig  0x2935960..0x2935ad7   [u8; 20], u64, signature

Callees, all interpreted as target code: the [u8; 20] leaf 0x2cd7d20, the u64 leaf 0x2cd7ac0, the
signature reader 0x2cd7830 (two calls of the four-word reader 0x2cd7d90, then one byte), the slow u64
reader 0x58225c0 (GOT 0x64e6c38) and the invalid-integer helper 0x5822700 (GOT 0x64e6c40, 0x64e7f78). Every row
records the result, the slice cursor (consumed) and the stored budget (bytes_read). The ELF is read as
data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-record-decoder-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-record-decoder-emulation/verify.py --write  # regenerate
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
# name: (start, end, fields, ok offsets {field: offset})
RECORDS = {
    "addr_u64": (0x29356C0, 0x29357A4, ("a20", "u64"), {"a20": 8, "u64": 0x20}),
    "addr_sig_a": (0x2455370, 0x245551C, ("a20", "sig"), {"a20": 8, "sig": 0x20}),
    "addr_sig_b": (0x24E80F0, 0x24E829C, ("a20", "sig"), {"a20": 8, "sig": 0x20}),
    "addr_sig_c": (0x29357B0, 0x293595C, ("a20", "sig"), {"a20": 8, "sig": 0x20}),
    "addr_u64_sig": (0x2935960, 0x2935AD7, ("a20", "u64", "sig"), {"a20": 8, "u64": 0x20, "sig": 0x28}),
}
CALLEES = {0x2CD7D20: 0x2CD7D86, 0x2CD7AC0: 0x2CD7BA5, 0x2CD7830: 0x2CD7953, 0x2CD7D90: 0x2CD7FAC,
           0x58225C0: 0x58226FC, 0x5822700: 0x582270E}
GOT = {0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F78: 0x5822700}
PANIC_SLOTS = (0x64DF830, 0x64DF848)  # the two panic calls at the end of 0x2cd7d90
PANIC_STUB = 0xF0000200
CHARGE = {"a20": (20,), "u64": (8,), "sig": (32, 32, 1)}

RESULT = X.HEAP_BASE + 0x100
DEC = X.HEAP_BASE + 0x80
INPUT = X.HEAP_BASE + 0x2000
SEEN = set()


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset([v[0] for v in RECORDS.values()] + list(CALLEES))
        self.memory.statics.update(GOT)
        for slot in PANIC_SLOTS:
            self.memory.statics[slot] = PANIC_STUB
        self.slots = {PANIC_STUB: self.panic}

    @staticmethod
    def panic(m):
        raise X.Panicked("panic call from the four-word reader")


def error_text(res, base):
    tag = res[base]
    if tag == 0:
        return "UnexpectedEnd(%d)" % struct.unpack_from("<Q", res, base + 8)[0]
    if tag == 2:
        return "LimitExceeded"
    if tag == 3:
        return "InvalidIntegerType(%d,%d)" % (res[base + 1], res[base + 2])
    raise X.Halt("unexpected error tag %d" % tag)


def parse(name, res):
    _, _, fields, offsets = RECORDS[name]
    tag = struct.unpack_from("<Q", res, 0)[0]
    if tag == 1:
        return "err", error_text(res, 8)
    if tag != 0:
        raise X.Halt("unexpected record tag %d" % tag)
    parts = []
    for field in fields:
        at = offsets[field]
        if field == "a20":
            parts.append(res[at:at + 20].hex())
        elif field == "u64":
            parts.append(str(struct.unpack_from("<Q", res, at)[0]))
        else:
            limbs = struct.unpack_from("<8Q", res, at)
            parts.append(",".join(str(v) for v in limbs) + "/" + str(res[at + 64]))
    return "ok", ":".join(parts)


def run(rig, name, raw, limit, start):
    entry = RECORDS[name][0]
    rig.memory.reset(0x8000)
    mem = rig.memory
    mem.put_bytes(RESULT, b"\x5a" * 0x80)
    if raw:
        mem.put_bytes(INPUT, raw)
    mem.put_bytes(DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, INPUT, len(raw), start))
    try:
        rig.run(entry, {X.RDI: RESULT, X.RSI: DEC})
    finally:
        SEEN.update(rig.seen)
    status, output = parse(name, mem.bytes_at(RESULT, 0x80))
    _, _, ptr, left, read = struct.unpack("<QQQQQ", mem.bytes_at(DEC, 40))
    consumed = len(raw) - left
    if ptr != INPUT + consumed:
        raise X.Halt("cursor pointer and length disagree")
    return status, output, consumed, read


ADDR = bytes(range(0x10, 0x24))
# Three value sets: one-byte varints, mixed widths, noncanonical widths. Each is a list of varints for
# the u64 field and the eight signature limbs, then the recovery byte.
SETS = {
    "small": (b"\x07", [bytes([0x21 + i]) for i in range(8)], b"\x1b"),
    "wide": (b"\xfd\x01\x02\x03\x04\x05\x06\x07\x08",
             [b"\x00", b"\xfa", b"\xfb\x34\x12", b"\xfc\x78\x56\x34\x12", b"\xfd" + b"\xff" * 8,
              b"\xfb\xfb\x00", b"\x07", b"\xfd\x11\x22\x33\x44\x55\x66\x77\x88"], b"\x1c"),
    "noncanonical": (b"\xfb\x05\x00",
                     [b"\xfc\x05\x00\x00\x00", b"\xfd\x06" + bytes(7), b"\xfb\x07\x00", b"\x08",
                      b"\xfc\x00\x01\x00\x00", b"\xfd\x00\x00\x01" + bytes(5), b"\xfb\x00\x00", b"\xfa"], b"\xff"),
}


def encode(fields, value_set, u64=None, limbs=None):
    """Field encodings in order, as (field label, bytes)."""
    u, ls, v = SETS[value_set]
    out = [("a20", ADDR)]
    if "u64" in fields:
        out.append(("u64", u64 if u64 is not None else u))
    if "sig" in fields:
        ls = list(ls)
        if limbs:
            for index, enc in limbs.items():
                if not 0 <= index < len(ls):
                    raise ValueError('limb index out of range: %r' % (index,))
                ls[index] = enc
        for i, enc in enumerate(ls):
            out.append(("limb%d" % i, enc))
        out.append(("v", v))
    return out


def charges(fields):
    """Cumulative budget after each claim, in claim order."""
    total, out = 0, []
    for field in fields:
        for c in CHARGE[field]:
            total += c
            out.append(total)
    return out


def cases(name):
    fields = RECORDS[name][2]
    rows = []
    # 1. Every value set cut at every byte, then complete with 0..3 trailing bytes. No limit.
    for value_set in SETS:
        raw = b"".join(enc for _, enc in encode(fields, value_set))
        for cut in range(len(raw)):
            rows.append((raw[:cut], None, 0))
        for pad in range(4):
            rows.append((raw + bytes(range(0xC0, 0xC0 + pad)), None, 0))
    # 2. Invalid markers in every varint slot: fd (u64 accepts it), fe and ff, with the rest of the record
    #    after them (fast path) and cut 0, 1 and 2 bytes after the marker (slow path).
    slots = (["u64"] if "u64" in fields else []) + (["limb%d" % i for i in range(8)] if "sig" in fields else [])
    for slot in slots:
        for marker, payload in ((b"\xfe", bytes(16)), (b"\xff", bytes(8))):
            if slot == "u64":
                parts = encode(fields, "small", u64=marker + payload)
            else:
                parts = encode(fields, "small", limbs={int(slot[4:]): marker + payload})
            head = b"".join(enc for label, enc in parts[:[l for l, _ in parts].index(slot)])
            raw = b"".join(enc for _, enc in parts)
            rows.append((raw, None, 0))
            for extra in range(3):
                rows.append((head + marker + payload[:extra], None, 0))
    # 3. Budget at every claim boundary: limit one below, at and one above each cumulative charge, with the
    #    complete record; the add overflowing at each claim (limit u64::MAX) and exceeding it by one
    #    (limit u64::MAX - 1); two mid-range starts; limit 0.
    marks = charges(fields)
    total = marks[-1]
    for value_set in ("small", "wide"):
        raw = b"".join(enc for _, enc in encode(fields, value_set))
        pairs = [(0, 0)]
        for c in marks:
            pairs += [(c - 1, 0), (c, 0), (c + 1, 0), (M, M - c + 1), (M - 1, M - c)]
        pairs += [(100, 100 - total), (100, 101 - total), (M, M - total), (M, M)]
        for limit, start in pairs:
            rows.append((raw, limit, start))
    # 4. Truncation at every field boundary under a limit that admits the whole record.
    parts = encode(fields, "wide")
    raw = b"".join(enc for _, enc in parts)
    at = 0
    for _, enc in parts:
        at += len(enc)
        for cut in (at - 1, at):
            if cut < len(raw):
                rows.append((raw[:cut], total, 0))
    return rows


HEADER = "kind\tinput\tlimit\tstart_read\tstatus\toutput\tconsumed\tbytes_read"


def row_text(name, raw, limit, start, result):
    status, output, consumed, read = result
    return "\t".join((name, raw.hex() or "-", "-" if limit is None else str(limit), str(start),
                      status, output, str(consumed), str(read)))


def generate(rig, safe=False):
    lines = []
    for name in RECORDS:
        for raw, limit, start in cases(name):
            try:
                lines.append(row_text(name, raw, limit, start, run(rig, name, raw, limit, start)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s" % exc)
    return lines


# One-byte edits; each must change rows.
MUTANTS = (
    (0x29356EF, 0x12, 0x13, "addr_u64: address Ok tag 0x12 -> 0x13"),
    (0x2935714, 0x12, 0x13, "addr_u64: u64 Ok tag 0x12 -> 0x13"),
    (0x24553AA, 0x12, 0x13, "addr_sig_a: address Ok tag 0x12 -> 0x13"),
    (0x24E812A, 0x12, 0x13, "addr_sig_b: address Ok tag 0x12 -> 0x13"),
    (0x29357EA, 0x12, 0x13, "addr_sig_c: address Ok tag 0x12 -> 0x13"),
    (0x29359E8, 0x01, 0x00, "addr_u64_sig: signature Err tag 1 -> 0"),
    (0x2CD7DB0, 0xDF, 0xE0, "0x2cd7d90: four-word overflow bound -0x21 -> -0x20"),
    (0x2CD7DC6, 0x76, 0x72, "0x2cd7d90: four-word limit compare jbe -> jb"),
    (0x2CD7DE1, 0x18, 0x20, "0x2cd7d90: first-limb refund 8 -> 0"),
    (0x2CD78CE, 0xFF, 0xFE, "0x2cd7830: recovery-byte overflow check -1 -> -2"),
    (0x2CD78E0, 0x73, 0x77, "0x2cd7830: recovery-byte limit compare jae -> ja"),
)


def coverage(image, seen):
    out = {}
    spans = {name: (v[0], v[1]) for name, v in RECORDS.items()}
    spans.update({"%#x" % s: (s, e) for s, e in CALLEES.items()})
    for name, (start, end) in spans.items():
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
    for name, (start, end, _, _) in RECORDS.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed for %s" % name)
    for start, end in CALLEES.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    rig = Rig(image)
    lines = generate(rig)
    seen = frozenset(SEEN)  # coverage of the unmodified target only
    text = "\n".join([HEADER, *lines]) + "\n"
    # The three addr_sig bodies must give identical rows.
    twins = {}
    for line in lines:
        kind, rest = line.split("\t", 1)
        if kind.startswith("addr_sig_"):
            twins.setdefault(kind, []).append(rest)
    if not (twins["addr_sig_a"] == twins["addr_sig_b"] == twins["addr_sig_c"]):
        raise X.EvidenceError("addr_sig twins disagree")
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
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
    print("OK: %d rows from 5 #115 record decoders; addr_sig twins identical; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
