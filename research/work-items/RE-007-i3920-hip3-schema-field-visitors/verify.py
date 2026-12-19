#!/usr/bin/env python3
"""Hip3Schema field-identifier visitors of node #115, run in the offline interpreter.

The five #115 FDEs below each take (sret, ptr, len) and write a two-byte
result: a result discriminant and a field index. They are the serde field
visitors of the HIP-3 `schema` record (owner row: RE-007 decode9 attribution).
`artifacts/node/115/hl-node` is never executed; tools/x86_115.py reads its
bytes after checking the SHA-256.

    python3 -B research/work-items/RE-007-i3920-hip3-schema-field-visitors/verify.py --check
    python3 -B research/work-items/RE-007-i3920-hip3-schema-field-visitors/verify.py --write
    python3 -B research/work-items/RE-007-i3920-hip3-schema-field-visitors/verify.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

ORACLE = HERE / "oracle.tsv"

# (va, end) from the complete .eh_frame FDE of each visitor.
VISITORS = [
    (0x2B949E0, 0x2B94B38),
    (0x2B94B40, 0x2B94C98),
    (0x443FE60, 0x443FFB8),
    (0x443FFC0, 0x4440118),
    (0x5469CD0, 0x5469E28),
]

# Field names whose bytes appear as compared immediates or rodata in the bodies.
NAMES = [
    "name",
    "full_name",
    "deployer",
    "oracle_updater",
    "fee_recipient",
    "asset_to_oi_cap",
    "sub_deployers",
    "override_fee_recipient",
]

# Single-byte target patches, each expected to change at least one oracle row.
# (description, visitor start, byte pattern in that body, offset in pattern, new byte)
MUTATIONS = [
    ("'name' immediate low byte n->m", 0x2B949E0, "813e6e616d65", 2, 0x6D),
    ("asset_to_oi_cap index 5->6", 0x2B949E0, "b105", 1, 0x06),
    ("deployer index 2->3", 0x2B949E0, "b102", 1, 0x03),
    ("full_name ninth byte e->f", 0x2B949E0, "4883f265", 3, 0x66),
    ("ignore index 7->0", 0x2B949E0, "b107", 1, 0x00),
    ("rmp Ok discriminant 9->8 in 'name' arm", 0x2B94B40, "c60009", 2, 0x08),
    ("length bound 0x12->0x11", 0x2B94B40, "4883fa12", 3, 0x11),
    ("oracle_updater index 3->1", 0x2B94B40, "b103", 1, 0x01),
    ("sret base rdi->rsi (mov %rsi,%rax)", 0x443FE60, "4889f8", 2, 0xF0),
    ("alias mask compare 0xffff->0xfffe", 0x443FFC0, "81f9ffff0000", 2, 0xFE),
    ("sub_deployers index 6->5", 0x5469CD0, "b106", 1, 0x05),
    ("length bias -4 -> -5", 0x5469CD0, "4883c2fc", 3, 0xFB),
]
# Read-only data patches (applied to a copy of the image bytes).
RODATA_MUTATIONS = [
    # 16-byte constant compared with bytes 0..15 of a 22-byte name
    ("rodata 0x454390 'override_fee_rec' o->O", 0x454390, 0x4F),
    # 16-byte constant compared with bytes 6..21 of a 22-byte name
    ("rodata 0x452ab0 'de_fee_recipient' t->T", 0x452ABF, 0x54),
    # jump-table entry for length 13 of 0x443ffc0 (table 0x7cc18c, entry 9)
    ("rodata 0x7cc1b0 length-13 jump entry low byte +0x10", 0x7CC1B0, None),
]


def resolve_mutations(img: X.Image) -> list[tuple[str, int, int]]:
    ends = dict(VISITORS)
    out = []
    for desc, start, pattern, at, byte in MUTATIONS:
        off = img.offset(start)
        body = img.blob[off:off + (ends[start] - start)]
        pat = bytes.fromhex(pattern)
        hit = body.find(pat)
        assert hit >= 0, desc
        va = start + hit + at
        assert body[hit + at] != byte, desc
        out.append((f"0x{va:x} ({desc})", va, byte))
    for desc, va, byte in RODATA_MUTATIONS:
        if byte is None:
            byte = (img.blob[img.offset(va)] + 0x10) & 0xFF
        out.append((desc, ("data", va), byte))
    return out


def inputs() -> list[bytes]:
    seen: dict[bytes, None] = {}

    def add(b: bytes) -> None:
        seen.setdefault(b, None)

    for n in NAMES:
        raw = n.encode()
        add(raw)
        add(raw.upper())
        add(raw[:1].upper() + raw[1:])
        for k in range(len(raw)):
            add(raw[:k])  # every proper prefix
            add(raw[k + 1:])  # every proper suffix
            add(raw[:k] + raw[k + 1:])  # one byte deleted
            for flip in (0x01, 0x20, 0x80 >> 1):
                b = bytearray(raw)
                b[k] ^= flip
                if b[k] < 0x80:
                    add(bytes(b))
        for tail in (b"s", b"_", b"\x00", b" ", b"x"):
            add(raw + tail)
            add(tail + raw)
        add(raw.replace(b"_", b""))
        add(raw.replace(b"_", b"-"))
    # Camel-case spellings a JSON writer of the same record might use.
    for camel in ("fullName", "oracleUpdater", "feeRecipient", "assetToOiCap",
                  "subDeployers", "overrideFeeRecipient"):
        add(camel.encode())
    # Each length the jump table covers and its neighbours.
    for n in range(0, 32):
        add(b"a" * n)
        add(b"\x00" * n)
    # Same-length decoys: each canonical length filled with another name's bytes.
    for n in NAMES:
        for m in NAMES:
            if m != n:
                add((m * 4).encode()[: len(n)])
    # Multi-byte UTF-8 at canonical lengths.
    for n in NAMES:
        add(("é" * len(n)).encode()[: len(n) - (len(n) % 2)] or b"")
    rng = random.Random(0x3920)
    alphabet = b"abcdefghijklmnopqrstuvwxyz_"
    for _ in range(400):
        n = rng.randrange(0, 30)
        add(bytes(rng.choice(alphabet) for _ in range(n)))
    return list(seen)


def run_one(img: X.Image, va: int, raw: bytes, patches: dict | None) -> tuple[int, int] | str:
    sret = X.HEAP_BASE + 0x100
    buf = X.HEAP_BASE + 0x200
    m = X.Machine(img, patches=patches)
    m.memory.put_bytes(sret, b"\xee" * 16)
    m.memory.put_bytes(buf, raw + b"\xcc" * 32)
    try:
        m.run(va, {X.RDI: sret, X.RSI: buf, X.RDX: len(raw)})
    except Exception as exc:  # a mutated body may leave the modelled ISA subset
        return f"trap:{type(exc).__name__}"
    return m.memory.read(sret, 1), m.memory.read(sret + 1, 1)


def oracle(img: X.Image, patches: dict | None = None) -> list[tuple[str, str, str]]:
    rows = []
    for raw in inputs():
        results = []
        for va, _ in VISITORS:
            r = run_one(img, va, raw, patches)
            results.append("trap" if isinstance(r, str) else f"{r[0]:02x}{r[1]:02x}")
        rows.append((raw.hex(), *results))
    return rows


def render(rows) -> str:
    head = "# input_hex\t" + "\t".join(f"0x{va:x}" for va, _ in VISITORS)
    lines = [head, "# each cell: result byte 0 (discriminant) then byte 1 (field index), hex"]
    lines += ["\t".join(r) for r in rows]
    return "\n".join(lines) + "\n"


def summary(rows) -> list[str]:
    out = []
    by_index: dict[int, set[str]] = {}
    discs = [set() for _ in VISITORS]
    for r in rows:
        raw = bytes.fromhex(r[0])
        cells = r[1:]
        idx = {c[2:] for c in cells}
        assert len(idx) == 1, (raw, cells)
        i = int(idx.pop(), 16)
        for k, c in enumerate(cells):
            discs[k].add(c[:2])
        if i != 7:
            by_index.setdefault(i, set()).add(raw.decode())
    out.append(f"vectors {len(rows)} x visitors {len(VISITORS)} = {len(rows) * len(VISITORS)} runs")
    for k, (va, _) in enumerate(VISITORS):
        out.append(f"0x{va:x} discriminant byte(s) {sorted(discs[k])}")
    for i in sorted(by_index):
        out.append(f"field index {i}: {sorted(by_index[i])}")
    out.append(f"every other input -> index 7 ({sum(1 for r in rows if r[1][2:] == '07')} vectors)")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    g.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    blob = X.BINARY.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == X.SHA256, "wrong target"
    img = X.Image(blob)
    for va, end in VISITORS:
        assert img.exact_fde(va) == (va, end), (hex(va), img.exact_fde(va))
    print(f"target {X.SHA256}")

    rows = oracle(img)
    assert not any(c == "trap" for r in rows for c in r[1:]), "unmutated visitor trapped"
    text = render(rows)
    for line in summary(rows):
        print(line)
    if args.write:
        ORACLE.write_text(text)
        print(f"wrote {ORACLE.name} sha256 {hashlib.sha256(text.encode()).hexdigest()}")
        return 0
    if args.check:
        ok = ORACLE.read_text() == text
        print(f"oracle.tsv re-derived: {'MATCH' if ok else 'DIFF'}")
        return 0 if ok else 1
    # self-test: every mutation must change at least one row
    failures = 0
    for desc, va, byte in resolve_mutations(img):
        if isinstance(va, tuple):
            blob2 = bytearray(blob)
            blob2[img.offset(va[1])] = byte
            mutated = oracle(X.Image(bytes(blob2)))
        else:
            mutated = oracle(img, {va: byte})
        changed = sum(1 for a, b in zip(rows, mutated) if a != b)
        verdict = "REJECTED" if changed else "SURVIVED"
        failures += changed == 0
        print(f"mutation {desc}: {changed} rows differ -> {verdict}")
    total = len(MUTATIONS) + len(RODATA_MUTATIONS)
    print(f"controls rejected {total - failures}/{total}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
