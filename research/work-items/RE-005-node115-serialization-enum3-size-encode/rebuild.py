#!/usr/bin/env python3
"""RE-005: node #115 0x2e374e0 (192 B) = <R as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>>, R(&E),
E = A(u64, u64) | B | C, relocation-qualified rebuild.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check       compare the committed body with the target FDE under its recorded relocation fields
  rebuild.py --rebuild     recompile harness/enum3.rs with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   compile the negative variants and print their lengths and non-relocation diffs

Flags: -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 plus the comparison flag
-Zinline-mir-hint-threshold=0 (RUSTC_BOOTSTRAP=1). Without that flag the error path of each ? is a 32-byte
copy and the window is not reproduced (see --negatives). Which source or build property of the real crate
has the same effect is not known.
The four relocation fields are compared as relocation-qualified spans; the destinations the target encodes
in them are reported, not used for the comparison. The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-005-node115-serialization-newtype-u8x32-decode"))
from byte_progress import compare, load_registry  # noqa: E402
from rebuild import Obj, check, load_target, read_va, sha  # noqa: E402

WINDOW = 0x2e374e0
WID = "node115-fp-re005-enum3-size-encode-2e374e0"
LABEL = "<R(&E: A(u64,u64)|B|C) as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> (0x2e374e0)"
BASE = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
CMP = ["-Zinline-mir-hint-threshold=0"]
PATTERN = r"1RNtNtCs[0-9A-Za-z_]+_12bincode_fork3enc6Encode6encode"
NEGATIVES = [
    ("default_mir_inlining", "enum3.rs", []),
    ("two_variants", "neg_two_variants.rs", CMP),
]
KEYS = ("offset", "type", "addend", "width")


def build(dest, src="enum3.rs", extra=CMP):
    env = dict(os.environ, RUSTC_BOOTSTRAP="1")

    def run(*args):
        subprocess.run(["rustc", "+1.95.0", *BASE, *map(str, args)], cwd=HERE / "harness", env=env,
                       check=True, capture_output=True)
    rlib = dest / "libbincode_fork.rlib"
    if not rlib.exists():
        run("--crate-type=rlib", "--crate-name=bincode_fork", "-Cembed-bitcode=yes", "-o", rlib, "bincode-fork/src/lib.rs")
    out = dest / (Path(src).stem + ".o")
    run(*extra, "--crate-type=rlib", "--emit=obj", "-Crelocation-model=pie", "--extern", f"bincode_fork={rlib}",
        "-o", out, src)
    return Obj(out.read_bytes()).function(PATTERN)


def relocs(fn):
    return [dict(offset=r["offset"], type=r["kind"], addend=r["addend"], width=4, symbol=r["symbol"])
            for r in fn["relocations"]]


def destinations(data, secs, rels):
    reg = dict((w["start"], w["id"]) for w in load_registry(ROOT)["windows"] if w.get("target") == "node115")
    out = []
    for r in rels:
        disp = struct.unpack("<i", read_va(data, secs, WINDOW + r["offset"], 4))[0]
        dest = WINDOW + r["offset"] + 4 + disp
        row = dict(offset=r["offset"], type=r["type"], target_destination=hex(dest))
        if r["type"] == 4:
            row["registry_window"] = reg.get(dest)
        out.append(row)
    return out


def report(data, secs, rows, fn):
    ext = dict((r["start"], r["end"]) for r in rows)
    body = fn["body"]
    check(ext.get(WINDOW) == WINDOW + len(body), "FDE extent of the window equals compiled length")
    tgt = read_va(data, secs, WINDOW, len(body))
    rels = relocs(fn)
    c = compare(body, tgt, rels)
    check(c["non_relocation_difference_offsets"] == [], "non-relocation bytes equal")
    raw_eq = sum(1 for a, b in zip(body, tgt) if a == b)
    dst = destinations(data, secs, rels)
    for d in dst:
        if d["type"] == 4:
            check(d["registry_window"] == "node115-w2-thinlto-29360e0", "PLT32 call lands on registered varint_encode_u64")
    rec = dict(id=WID, label=LABEL, start=WINDOW, end=WINDOW + len(body), length=len(body), source_offset=0,
               target_body_sha256=sha(tgt), source_body_sha256=sha(body), raw_equal_bytes=raw_eq,
               relocation_count=len(rels), relocation_qualified=True, non_relocation_diffs=0,
               relocations=[dict((k, r[k]) for k in KEYS) for r in rels],
               relocation_symbols=[r["symbol"] for r in rels], target_destinations=dst)
    return dict(schema_version=1, work_item=HERE.name, component="serialization",
                target=dict(path="artifacts/node/115/hl-node",
                            sha256="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"),
                rustc="1.95.0 (59807616e 2026-04-14)", flags=BASE + CMP + ["-Crelocation-model=pie", "--emit=obj"],
                compiled_symbol=fn["symbol"], bodies_sha256=sha(body), records=[rec],
                total=dict(windows=1, bytes=len(body), raw_equal_bytes=raw_eq, relocations=len(rels)))


def negatives(data, secs, rows):
    n = dict((r["start"], r["end"] - r["start"]) for r in rows)[WINDOW]
    tgt = read_va(data, secs, WINDOW, n)
    with tempfile.TemporaryDirectory() as tmp:
        for name, src, extra in NEGATIVES:
            fn = build(Path(tmp), src, extra)
            b = fn["body"]
            eq = sum(1 for i in range(min(len(b), n)) if b[i] == tgt[i])
            same = len(b) == n and compare(b, tgt, relocs(fn))["non_relocation_difference_offsets"] == []
            print(f"NEGATIVE {name}: {len(b)} B (target {n} B), {eq}/{n} B equal at the same offset, "
                  f"equal outside relocations: {same}")
            check(not same, f"negative {name} unexpectedly reproduces the window")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ("--check", "--rebuild", "--write", "--negatives"):
        g.add_argument(f, action="store_true")
    a = ap.parse_args()
    data, secs, rows = load_target()
    rec_path, blob_path = HERE / "records.json", HERE / "bodies.bin"
    if a.negatives:
        negatives(data, secs, rows)
        return
    if a.check:
        saved = json.loads(rec_path.read_text(encoding="utf-8"))
        blob = blob_path.read_bytes()
        check(sha(blob) == saved["bodies_sha256"], "bodies.bin digest")
        for r in saved["records"]:
            body = blob[r["source_offset"]:r["source_offset"] + r["length"]]
            tgt = read_va(data, secs, r["start"], r["length"])
            c = compare(body, tgt, r["relocations"])
            check(sha(tgt) == r["target_body_sha256"] and c["non_relocation_difference_offsets"] == [],
                  hex(r["start"]) + " equal outside relocations")
            print(f"OK {r['start']:#x}..{r['end']:#x} {r['length']} B, {r['raw_equal_bytes']} raw-equal, "
                  f"{r['relocation_count']} relocation fields, 0 non-relocation diffs")
        print("CHECK OK")
        return
    with tempfile.TemporaryDirectory() as tmp:
        fn = build(Path(tmp))
    rep = report(data, secs, rows, fn)
    r = rep["records"][0]
    print("compiled", fn["symbol"], len(fn["body"]), "B")
    for d in r["target_destinations"]:
        print("relocation", d)
    print(f"REBUILT {r['start']:#x}..{r['end']:#x} {r['length']} B, {r['raw_equal_bytes']} raw-equal, "
          f"{r['relocation_count']} relocation fields, 0 non-relocation diffs")
    if a.write:
        rec_path.write_text(json.dumps(rep, indent=1) + chr(10), encoding="utf-8")
        blob_path.write_bytes(fn["body"])
        print("WROTE records.json bodies.bin")
    else:
        check(json.loads(rec_path.read_text(encoding="utf-8")) == rep and blob_path.read_bytes() == fn["body"],
              "rebuild differs from committed outputs")
    print("REBUILD OK")


if __name__ == "__main__":
    main()
