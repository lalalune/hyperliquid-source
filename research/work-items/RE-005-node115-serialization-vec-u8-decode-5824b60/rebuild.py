#!/usr/bin/env python3
"""RE-005: node #115 0x5824b60, bincode_fork decode_vec_with::<u8> (249 B), relocation-qualified rebuild.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     compare the committed body with the target FDE under its recorded relocations
  rebuild.py --rebuild   recompile (rustc 1.95.0, ThinLTO, tikv-jemallocator 0.6.0) and require identical outputs
  rebuild.py --write     --rebuild, then write bodies.bin and records.json

The build is the one of RE-005-i3929-serialization-vec-decode (bincode_fork rlib, types_crate rlib, app bin
with -C lto=thin -C save-temps) with the sources in this directory. tikv-jemallocator is built offline with
cargo from the local cargo cache (Cargo.lock of RE-005-node115-bincode-fork-cgu-reloc-placements), unless
--jemalloc-deps names a deps directory. The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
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
VA = 0x5824b60
LOCK = "research/work-items/RE-005-node115-bincode-fork-cgu-reloc-placements/harness/Cargo.lock"
FLAGS = ["+1.95.0", "--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin"]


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


def jemalloc_deps(tmp):
    ws = tmp / "jem"
    (ws / "src").mkdir(parents=True)
    (ws / "Cargo.toml").write_text("[package]\nname = 'jem'\nversion = '0.1.0'\nedition = '2021'\n\n"
                                   "[dependencies]\ntikv-jemallocator = '=0.6.0'\n\n"
                                   "[profile.release]\nopt-level = 3\nlto = 'thin'\noverflow-checks = true\n", encoding="utf-8")
    (ws / "src/lib.rs").write_text("", encoding="utf-8")
    shutil.copy(ROOT / LOCK, ws / "Cargo.lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-p", "tikv-jemallocator"],
                   cwd=ws, check=True, capture_output=True)
    return ws / "target/release/deps"


def build(deps):
    with tempfile.TemporaryDirectory(prefix="hl-vecu8-") as t:
        tmp = Path(t)
        deps = deps or jemalloc_deps(tmp)
        jem, = sorted(Path(deps).glob("libtikv_jemallocator-*.rlib"))
        run = lambda *a: subprocess.run(["rustc", *FLAGS, *map(str, a)], check=True, capture_output=True)
        run("--crate-name=bincode_fork", "--crate-type=rlib", "-o", tmp / "libbincode_fork.rlib", HERE / "bincode_fork.rs")
        run("--crate-name=types_crate", "--crate-type=rlib", "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib",
            "-o", tmp / "libtypes_crate.rlib", HERE / "types_crate.rs")
        (tmp / "app").mkdir()
        run("--crate-name=app", "--crate-type=bin", "-C", "save-temps", "-L", f"dependency={deps}", "-L", f"dependency={tmp}",
            "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib", "--extern", f"types_crate={tmp}/libtypes_crate.rlib",
            "--extern", f"tikv_jemallocator={jem}", HERE / "app.rs", "--out-dir", tmp / "app")
        hits = []
        for o in sorted((tmp / "app").glob("app.app.*.o")):
            for name, body, rel in obj_functions(o.read_bytes()):
                if "15decode_vec_with" in name and any(r["symbol"] == "_rjem_calloc" for r in rel):
                    hits.append((name, body, rel))
        check(len(hits) == 1, f"{len(hits)} decode_vec_with instances call _rjem_calloc")
        return hits[0]


def load_target():
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA256, "target SHA-256")
    _, rows, _ = fde_extents(data)
    end = next(r["end"] for r in rows if r["start"] == VA)
    sec = next(s for s in sections(data) if s["type"] != 8 and s["address"] <= VA and end <= s["address"] + s["size"])
    off = sec["offset"] + VA - sec["address"]
    return data[off:off + end - VA]


def report(name, body, rel, tgt):
    c = compare(body, tgt, rel)
    check(c["relocation_qualified"], "non-relocation differences " + str(c["non_relocation_difference_offsets"]))
    fields = []
    for r in rel:
        disp = struct.unpack_from("<i", tgt, r["offset"])[0]
        fields.append(dict(r, target_field_destination=hex(VA + r["offset"] + 4 + disp)))
    return dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                records=[dict(start=VA, end=VA + len(tgt), target_body_sha256=sha(tgt), body_sha256=sha(body),
                              source_offset=0, source_length=len(body), compiled_symbol=name, relocations=fields,
                              bytes=c["bytes"], raw_equal_bytes=c["raw_equal_bytes"],
                              relocation_bytes=c["relocation_bytes"],
                              equal_non_relocation_bytes=c["equal_non_relocation_bytes"],
                              non_relocation_bytes=c["non_relocation_bytes"])])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--rebuild", action="store_true")
    g.add_argument("--write", action="store_true")
    ap.add_argument("--jemalloc-deps", type=Path)
    a = ap.parse_args()
    tgt = load_target()
    rp, bp = HERE / "records.json", HERE / "bodies.bin"
    if a.check:
        rec = json.loads(rp.read_text(encoding="utf-8"))["records"][0]
        body = bp.read_bytes()
        check(sha(body) == rec["body_sha256"], "bodies.bin digest")
        rep = report(rec["compiled_symbol"], body, [{k: r[k] for k in ("offset", "width", "kind", "addend", "symbol")}
                                                    for r in rec["relocations"]], tgt)
        check(rep["records"][0] == rec, "records.json")
    else:
        name, body, rel = build(a.jemalloc_deps)
        rep = report(name, body, rel, tgt)
        if a.write:
            rp.write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
            bp.write_bytes(body)
            print("WROTE records.json bodies.bin")
        else:
            check(json.loads(rp.read_text(encoding="utf-8")) == rep and bp.read_bytes() == body, "rebuild differs from committed outputs")
    r = rep["records"][0]
    for f in r["relocations"]:
        print(f"  reloc +{f['offset']} kind {f['kind']} {f['symbol'] or '(local)'} -> node field points at {f['target_field_destination']}")
    print(f"{'CHECK' if a.check else 'REBUILD'} OK: {VA:#x}..{r['end']:#x} {r['bytes']} B, {r['raw_equal_bytes']} raw-equal, "
          f"{r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']} non-relocation bytes equal, "
          f"{len(r['relocations'])} relocations ({r['relocation_bytes']} B)")


if __name__ == "__main__":
    main()
