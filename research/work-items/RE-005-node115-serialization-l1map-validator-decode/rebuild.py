#!/usr/bin/env python3
"""RE-005: node #115 L1Map<User, ValidatorState> decode 0x4de6040 (partial) and its Vec::dedup_by helper 0x5b2d7c0.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check      compare the committed bodies with the target FDEs
  rebuild.py --rebuild    recompile and require outputs identical to bodies.bin and records.json
  rebuild.py --write      --rebuild, then write bodies.bin and records.json
  rebuild.py --negative   source controls that must not reproduce the final shapes

The build is cargo +1.95.0 --release --offline on harness/ (opt-level 3, lto thin, overflow-checks,
codegen-units 16, tikv-jemallocator 0.6.0) with RUSTFLAGS=-Csave-temps -Csymbol-mangling-version=v0.
No -Z or comparison flags. The captured binary is parsed, never executed.

0x5b2d7c0 (499 B) is compared whole; it has no relocations. 0x4de6040 (453 B) is partial: node #115 calls
driftsort_main through a GOT slot (ff 15, 6 B) where the harness emits a direct call (e8, 5 B). The
script aligns the two bodies around that one call and reports the equal bytes on each side.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEDUP_VA = 0x5B2D7C0
DECODE_VA = 0x4DE6040
DEDUP_SYM = "8dedup_by"
DECODE_SYM = "6l1_map5L1MapNtNtB5_4user4UserNtNtB5_7staking14ValidatorStateENtCskXugAcv34E5_12bincode_fork6Decode6decode"
GOT_CALL = bytes([0xFF, 0x15])

FINAL = "            Ok(Self::from(decode_vec_with(d, decode_row::<D>)?))"
NEGATIVES = [
    ("let rows = ...?; Ok(Self::from(rows))",
     "            let rows = decode_vec_with(d, decode_row::<D>)?;\n            Ok(Self::from(rows))"),
    (".map(Self::from)", "            decode_vec_with(d, decode_row::<D>).map(Self::from)"),
]
SWAP = """            rows.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });"""
NOSWAP = "            rows.dedup_by(|a, b| a.0 == b.0);"


def check(ok, msg):
    if not ok:
        raise SystemExit("FAIL: " + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def obj_functions(data):
    shoff = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
    symtab = next(s for s in sh if s[1] == 2)
    strs = sh[symtab[6]][4]
    cstr = lambda pos: data[pos:data.index(b"\0", pos)].decode()
    syms = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", data, pos)
        syms.append((cstr(strs + name), info & 15, shndx, value, size))
    rel = {}
    for s in sh:
        if s[1] == 4:
            rows = []
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, add = struct.unpack_from("<QQq", data, pos)
                rows.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=add, symbol=syms[info >> 32][0]))
            rel[s[7]] = rows
    for name, typ, idx, value, size in syms:
        if typ == 2 and idx and value == 0 and size == sh[idx][5]:
            yield name, data[sh[idx][4]:sh[idx][4] + size], rel.get(idx, [])


def build(replace=None):
    with tempfile.TemporaryDirectory(prefix="hl-l1map-decode-") as t:
        tmp = Path(t)
        shutil.copytree(HERE / "harness", tmp / "ws")
        if replace:
            main = tmp / "ws/app/src/main.rs"
            src = main.read_text(encoding="utf-8")
            for old, new in replace:
                check(src.count(old) == 1, "anchor " + old[:40])
                src = src.replace(old, new)
            main.write_text(src, encoding="utf-8")
        env = dict(os.environ, RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--target-dir", str(tmp / "t")],
                       cwd=tmp / "ws", env=env, check=True, capture_output=True)
        found = dict()
        for o in sorted((tmp / "t/release/deps").glob("app-*.o")):
            for name, body, rel in obj_functions(o.read_bytes()):
                for key in (DEDUP_SYM, DECODE_SYM):
                    if key in name:
                        check(key not in found, "duplicate " + key)
                        found[key] = (name, body, rel)
        return found


def load_target(va):
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA256, "target SHA-256")
    _, rows, _ = fde_extents(data)
    end = next(r["end"] for r in rows if r["start"] == va)
    sec = next(s for s in sections(data) if s["type"] != 8 and s["address"] <= va and end <= s["address"] + s["size"])
    off = sec["offset"] + va - sec["address"]
    return data[off:off + end - va]


def dedup_record(name, body, rel, tgt):
    c = compare(body, tgt, rel)
    check(c["relocation_qualified"] and c["raw_equal_bytes"] == len(tgt), "0x5b2d7c0 raw identity")
    return dict(start=DEDUP_VA, end=DEDUP_VA + len(tgt), target_body_sha256=sha(tgt), body_sha256=sha(body),
                source_body_sha256=sha(body),
                source_offset=0, source_length=len(body), compiled_symbol=name, relocations=rel,
                bytes=c["bytes"], raw_equal_bytes=c["raw_equal_bytes"], relocation_bytes=c["relocation_bytes"],
                equal_non_relocation_bytes=c["equal_non_relocation_bytes"],
                non_relocation_bytes=c["non_relocation_bytes"], status="raw-equal")


def decode_partial(name, body, rel, tgt, offset):
    """Align the bodies around the one GOT-vs-direct driftsort call and count equal bytes."""
    check(len(tgt) == len(body) + 1, "decode length %d vs %d" % (len(body), len(tgt)))
    masked = set()
    for r in rel:
        masked.update(range(r["offset"], r["offset"] + r["width"]))
    p = next(i for i in range(len(body)) if i not in masked and body[i] != tgt[i])
    check(body[p] == 0xE8 and tgt[p:p + 2] == GOT_CALL, "first difference at +%d is not the driftsort call" % p)
    call = [r for r in rel if r["offset"] == p + 1]
    check(len(call) == 1 and "driftsort_main" in call[0]["symbol"], "direct driftsort call relocation")
    got = DECODE_VA + p + 6 + struct.unpack_from("<i", tgt, p + 2)[0]
    prefix_raw = sum(body[i] == tgt[i] for i in range(p))
    prefix_nonrel = [i for i in range(p) if i not in masked]
    check(all(body[i] == tgt[i] for i in prefix_nonrel), "prefix non-relocation bytes")
    diffs, suffix_raw, suffix_nonrel = [], 0, 0
    for i in range(p + 5, len(body)):
        suffix_raw += body[i] == tgt[i + 1]
        if i not in masked:
            suffix_nonrel += 1
            if body[i] != tgt[i + 1]:
                diffs.append(i)
    return dict(start=DECODE_VA, end=DECODE_VA + len(tgt), target_body_sha256=sha(tgt), body_sha256=sha(body),
                source_offset=offset, source_length=len(body), compiled_symbol=name, compiled_relocations=rel,
                status="partial, not registered", bytes=len(tgt),
                residual=dict(offset=p, target=tgt[p:p + 6].hex(), compiled=body[p:p + 5].hex(),
                              target_got_slot=hex(got), note="#115 calls driftsort_main through a GOT slot"),
                prefix_bytes=p, prefix_raw_equal=prefix_raw, prefix_non_relocation_equal=len(prefix_nonrel),
                suffix_bytes_compiled=len(body) - p - 5, suffix_raw_equal_shifted=suffix_raw,
                suffix_non_relocation_bytes=suffix_nonrel, suffix_non_relocation_difference_offsets=diffs)


def report(found):
    check(set(found) == set([DEDUP_SYM, DECODE_SYM]), "both functions compiled")
    d = dedup_record(*found[DEDUP_SYM], load_target(DEDUP_VA))
    p = decode_partial(*found[DECODE_SYM], load_target(DECODE_VA), d["source_length"])
    body = found[DEDUP_SYM][1] + found[DECODE_SYM][1]
    return dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)", records=[d, p]), body


def show(rep):
    d, p = rep["records"]
    r = p["residual"]
    print("0x5b2d7c0 Vec::dedup_by: %d B, %d raw-equal, %d relocations" % (d["bytes"], d["raw_equal_bytes"], len(d["relocations"])))
    print("0x4de6040 L1Map decode PARTIAL: target %d B, compiled %d B; first difference +%d: target %s (call via GOT %s) vs compiled %s"
          % (p["bytes"], p["source_length"], r["offset"], r["target"], r["target_got_slot"], r["compiled"]))
    print("  prefix %d B: %d raw-equal, all %d non-relocation bytes equal"
          % (p["prefix_bytes"], p["prefix_raw_equal"], p["prefix_non_relocation_equal"]))
    n = p["suffix_non_relocation_bytes"]
    dd = p["suffix_non_relocation_difference_offsets"]
    print("  suffix %d B (target shifted +1): %d raw-equal, %d/%d non-relocation equal; differing compiled offsets %s"
          % (p["suffix_bytes_compiled"], p["suffix_raw_equal_shifted"], n - len(dd), n, dd))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ("--check", "--rebuild", "--write", "--negative"):
        g.add_argument(f, action="store_true")
    a = ap.parse_args()
    rp, bp = HERE / "records.json", HERE / "bodies.bin"
    if a.negative:
        tgt = load_target(DECODE_VA)
        for label, new in NEGATIVES:
            name, body, rel = build([(FINAL, new)])[DECODE_SYM]
            print("NEGATIVE decode body %s: %d B (final source compiles to %d B)" % (label, len(body), len(tgt) - 1))
            check(len(body) != len(tgt) - 1, label + " control has the final length")
        found = build([(SWAP, NOSWAP)])
        dtgt = load_target(DEDUP_VA)
        nb = found[DEDUP_SYM][1] if DEDUP_SYM in found else b""
        eq = sum(x == y for x, y in zip(nb, dtgt))
        print("NEGATIVE dedup closure without swap: out-of-line dedup_by %d B (target %d B), %d bytes equal at the same offset"
              % (len(nb), len(dtgt), eq))
        check(nb != dtgt, "no-swap control reproduces 0x5b2d7c0")
        return
    if a.check:
        rec = json.loads(rp.read_text(encoding="utf-8"))
        blob = bp.read_bytes()
        d, p = rec["records"]
        b1 = blob[:d["source_length"]]
        b2 = blob[p["source_offset"]:p["source_offset"] + p["source_length"]]
        check(sha(b1) == d["body_sha256"] and sha(b2) == p["body_sha256"], "bodies.bin digests")
        rep, _ = report(dict([(DEDUP_SYM, (d["compiled_symbol"], b1, d["relocations"])),
                              (DECODE_SYM, (p["compiled_symbol"], b2, p["compiled_relocations"]))]))
        check(rep == rec, "records.json")
    else:
        rep, body = report(build())
        if a.write:
            rp.write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
            bp.write_bytes(body)
            print("WROTE records.json bodies.bin")
        else:
            check(json.loads(rp.read_text(encoding="utf-8")) == rep and bp.read_bytes() == body, "rebuild differs from committed outputs")
    show(rep)
    print("CHECK OK" if a.check else "REBUILD OK")


if __name__ == "__main__":
    main()
