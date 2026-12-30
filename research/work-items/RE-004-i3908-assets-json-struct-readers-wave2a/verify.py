#!/usr/bin/env python3
"""Verify and rebuild RE-004-i3908-assets-json-struct-readers-wave2a (node #115, issue #3908).

Reconstructs 7 previously unregistered first-party `assets` serde_json struct decoders
(27,326 B total, 0 non-relocation byte diffs, 0 crates.io registry dependencies):
  first (0x1e..0x1f):
    - 0x1ecec00 (5,845 B): DeployerState
    - 0x1effb60 (7,485 B): PerpMeta
    - 0x1f14120 (3,654 B): MarginTableSerde
    - 0x1f28660 (1,839 B): SpotInfo
    - 0x1f63990 (3,256 B): PerpAssetInfo
  second (0x3f..0x41):
    - 0x3fdff30 (3,342 B): PerpAssetInfo
    - 0x40726e0 (1,905 B): SpotInfo

Usage:
  python3 verify.py              # verify committed records.json + bodies.bin against #115
  python3 verify.py --rebuild    # clean empty-CARGO_HOME offline rebuild + verify
  python3 verify.py --write      # rebuild and write bodies.bin + records.json
  python3 verify.py --self-test  # verify committed + 5 negative corruption controls
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "assets_json_wave2a"

SPECS = [
    # (id_suffix, label, kind, mod_tag, struct_name, start_va, expected_size, required_strings, required_callees)
    (
        "1ecec00",
        "assets DeployerState serde_json StrRead first decoder (0x1ecec00)",
        "first",
        "at_1ecec00",
        "DeployerState",
        0x1ECEC00,
        5845,
        [b"struct DeployerState with 5 elements"],
        [0x1E3E040, 0x1E3E5E0, 0x1E41B20, 0x2D1CE30],
    ),
    (
        "1effb60",
        "assets PerpMeta serde_json StrRead first decoder (0x1effb60)",
        "first",
        "at_1effb60",
        "PerpMeta",
        0x1EFFB60,
        7485,
        [b"struct PerpMeta with 5 elements"],
        [0x1E41B20, 0x1E39D90, 0x2D69620],
    ),
    (
        "1f14120",
        "assets MarginTableSerde serde_json StrRead first decoder (0x1f14120)",
        "first",
        "at_1f14120",
        "MarginTableSerde",
        0x1F14120,
        3654,
        [b"struct MarginTableSerde with 3 elements"],
        [0x1E2C860, 0x1E41B20],
    ),
    (
        "1f28660",
        "assets SpotInfo serde_json StrRead first decoder (0x1f28660)",
        "first",
        "at_1f28660",
        "SpotInfo",
        0x1F28660,
        1839,
        [b"struct SpotInfo with 2 elements"],
        [0x1E40740, 0x1E3E040],
    ),
    (
        "1f63990",
        "assets PerpAssetInfo serde_json StrRead first decoder (0x1f63990)",
        "first",
        "at_1f63990",
        "PerpAssetInfo",
        0x1F63990,
        3256,
        [b"struct PerpAssetInfo with 4 elements"],
        [0x1D77470, 0x1DF1480, 0x2925500, 0x1E41B20],
    ),
    (
        "3fdff30",
        "assets PerpAssetInfo serde_json StrRead second decoder (0x3fdff30)",
        "second",
        "at_3fdff30",
        "PerpAssetInfo",
        0x3FDFF30,
        3342,
        [b"struct PerpAssetInfo with 4 elements"],
        [0x3F86140, 0x3EF32A0, 0x3C418A0, 0x3FD60A0],
    ),
    (
        "40726e0",
        "assets SpotInfo serde_json StrRead second decoder (0x40726e0)",
        "second",
        "at_40726e0",
        "SpotInfo",
        0x40726E0,
        1905,
        [b"struct SpotInfo with 2 elements"],
        [0x3FD4E20, 0x3FD2100],
    ),
]


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_elf_helpers():
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import fde_extents

    data = TARGET.read_bytes()
    actual_sha = sha256_bytes(data)
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    fdes = {e["start"]: e["end"] - e["start"] for e in fde_extents(data)[1]}

    # Parse PT_LOAD and .rela.dyn + .text
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    loads = []
    for i in range(phnum):
        pt, _, off, va, _, fsz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if pt == 1:
            loads.append((va, va + fsz, off))

    shoff, = struct.unpack_from("<Q", data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    _, _, _, _, shstroff, shstrsz, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", data, shoff + shstrndx * shentsize)
    shstr = data[shstroff:shstroff + shstrsz]
    text_va = text_off = text_sz = 0
    rela = {}
    for i in range(shnum):
        no, _, _, va, off, sz, _, _, _, es = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        nm = shstr[no:shstr.index(b"\x00", no)].decode("ascii", "replace")
        if nm == ".text":
            text_va, text_off, text_sz = va, off, sz
        elif nm == ".rela.dyn":
            for pos in range(off, off + sz, es):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
                if (r_info & 0xFFFFFFFF) == 8:
                    rela[r_off] = r_add

    def read_va(va: int, n: int) -> bytes:
        for lo, hi, off in loads:
            if lo <= va and va + n <= hi:
                return data[off + va - lo : off + va - lo + n]
        return b""

    return data, fdes, text_va, text_off, text_sz, rela, read_va


def load_object_functions():
    spec = importlib.util.spec_from_file_location(
        "std_census", ROOT / "research/work-items/RE-002-node115-std-census/census.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.object_functions


def check_lockfile_zero_registry() -> None:
    lock = (HERE / "Cargo.lock").read_text()
    if "registry+" in lock or "crates.io" in lock:
        raise ValueError("Cargo.lock contains forbidden registry/crates.io entry")


def rebuild_all(tmp_root: Path | None = None) -> dict[int, tuple[str, bytes, list[dict]]]:
    check_lockfile_zero_registry()
    object_functions = load_object_functions()
    results: dict[int, tuple[str, bytes, list[dict]]] = {}

    def _run_in(base: Path) -> None:
        clean_home = base / "cargo-home"
        clean_home.mkdir(parents=True, exist_ok=True)
        for kind in ("first", "second"):
            tdir = base / f"target-{kind}"
            env = dict(
                os.environ,
                CARGO_HOME=str(clean_home),
                RUSTFLAGS="-Csymbol-mangling-version=v0",
                CARGO_INCREMENTAL="0",
                CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "8"),
            )
            cmd = [
                "cargo",
                "+1.95.0",
                "rustc",
                "--manifest-path",
                str(HERE / "Cargo.toml"),
                "--offline",
                "--locked",
                "--release",
                "--target-dir",
                str(tdir),
            ]
            if kind == "second":
                cmd += ["--features", "second"]
            cmd += ["--", "-Csave-temps", "-Clinker=true"]
            subprocess.run(cmd, cwd=str(HERE), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

            want = {sp[3]: sp for sp in SPECS if sp[2] == kind}
            for p in sorted(glob.glob(str(tdir / f"release/deps/{BIN_NAME}-*.rcgu.o"))):
                if "no-opt" in p or p.endswith(".rcgu.o.rcgu.o"):
                    continue
                obj = Path(p).read_bytes()
                if obj[:4] != b"\x7fELF":
                    continue
                for syms, body, rel in object_functions(obj):
                    sym = syms[0]
                    if "deserialize_struct" not in sym or len(body) < 200:
                        continue
                    for mod_tag, sp in want.items():
                        if mod_tag in sym and len(body) == sp[6]:
                            rel_rows = [{"offset": o, "width": 4, "kind": k, "addend": a} for o, k, a in rel]
                            results[sp[5]] = (sym, body, rel_rows)

    if tmp_root is not None:
        _run_in(tmp_root)
    else:
        with tempfile.TemporaryDirectory(prefix="assets-w2a-") as td:
            _run_in(Path(td))

    for sp in SPECS:
        if sp[5] not in results:
            raise RuntimeError(f"rebuild did not emit {sp[4]} at 0x{sp[5]:x} (expected {sp[6]} B)")
    return results


def verify_record(
    rec: dict,
    body: bytes,
    target_blob: bytes,
    fdes: dict[int, int],
    rela: dict[int, int],
    read_va,
) -> tuple[int, int]:
    start = int(rec["start"], 16) if isinstance(rec["start"], str) else int(rec["start"])
    end = int(rec["end"], 16) if isinstance(rec["end"], str) else int(rec["end"])
    size = end - start
    if start not in fdes:
        raise ValueError(f"0x{start:x} not a valid #115 .eh_frame FDE start")
    if fdes[start] != size:
        raise ValueError(f"0x{start:x} FDE extent mismatch: record={size} vs #115={fdes[start]}")
    if len(body) != size:
        raise ValueError(f"0x{start:x} body length mismatch: {len(body)} != {size}")
    if sha256_bytes(body) != rec["body_sha256"]:
        raise ValueError(f"0x{start:x} body SHA-256 mismatch")

    tgt = read_va(start, size)
    if sha256_bytes(tgt) != rec["target_body_sha256"]:
        raise ValueError(f"0x{start:x} target_body_sha256 mismatch")

    mask = set()
    relocs = rec["relocations"]
    for r in relocs:
        off = r["offset"]
        w = r.get("width", 4)
        if w != 4 or off < 0 or off + 4 > size:
            raise ValueError(f"0x{start:x} invalid relocation {r}")
        mask.update(range(off, off + 4))

    diffs = [i for i in range(size) if i not in mask and body[i] != tgt[i]]
    if diffs:
        raise ValueError(f"0x{start:x} {len(diffs)} non-relocation byte diffs (first={diffs[:8]})")

    # Verify target-grounded E8 call targets & RIP-relative expected strings (Rule-H strict)
    found_callees = set()
    found_rodata = bytearray()
    for r in relocs:
        off = r["offset"]
        disp = struct.unpack_from("<i", tgt, off)[0]
        target_va = start + off + 4 + disp
        if off >= 1 and tgt[off - 1] == 0xE8:
            found_callees.add(target_va)
        else:
            # Check direct rodata or .data.rel.ro pointer slot
            if target_va in rela:
                str_va = rela[target_va]
                found_rodata.extend(read_va(str_va, 64))
            else:
                found_rodata.extend(read_va(target_va, 64))

    sp_map = {sp[5]: sp for sp in SPECS}
    sp = sp_map[start]
    for req_s in sp[7]:
        if req_s not in found_rodata:
            raise ValueError(f"0x{start:x} missing required #115 .rodata string {req_s!r}")
    for req_c in sp[8]:
        if req_c not in found_callees:
            raise ValueError(f"0x{start:x} missing required #115 callee 0x{req_c:x}")

    raw_eq = sum(1 for i in range(size) if body[i] == tgt[i])
    return size, raw_eq


def verify_committed(records_path: Path, bodies_path: Path) -> dict:
    check_lockfile_zero_registry()
    data, fdes, text_va, text_off, text_sz, rela, read_va = load_elf_helpers()
    meta = json.loads(records_path.read_text())
    if meta.get("target_sha256") != TARGET_SHA256:
        raise ValueError("records.json target_sha256 mismatch")
    bodies = bodies_path.read_bytes()
    if sha256_bytes(bodies) != meta.get("bodies_sha256"):
        raise ValueError("bodies.bin sha256 mismatch")
    recs = meta["records"]
    if len(recs) != len(SPECS):
        raise ValueError(f"expected {len(SPECS)} records, got {len(recs)}")

    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0
    for rec in recs:
        off = rec["offset"]
        length = rec["length"]
        body = bodies[off : off + length]
        sz, raw_eq = verify_record(rec, body, data, fdes, rela, read_va)
        tot_bytes += sz
        tot_raw += raw_eq
        tot_relocs += len(rec["relocations"])
    return {
        "records": len(recs),
        "total_bytes": tot_bytes,
        "raw_equal_bytes": tot_raw,
        "non_reloc_equal_bytes": tot_bytes - tot_relocs * 4,
        "relocations": tot_relocs,
    }


def write_artifacts() -> None:
    data, fdes, text_va, text_off, text_sz, rela, read_va = load_elf_helpers()
    built = rebuild_all()
    bodies = bytearray()
    recs = []
    for sp in SPECS:
        id_sfx, label, kind, mod_tag, sname, start, exp_sz, req_strs, req_callees = sp
        sym, body, rel_rows = built[start]
        assert len(body) == exp_sz
        off = len(bodies)
        bodies.extend(body)
        tgt = read_va(start, exp_sz)
        recs.append(
            {
                "id": f"node115-i3908-assets-json-w2a-{id_sfx}",
                "label": label,
                "component": "assets",
                "kind": kind,
                "struct_name": sname,
                "symbol": sym,
                "start": start,
                "end": start + exp_sz,
                "offset": off,
                "source_offset": off,
                "length": exp_sz,
                "body_sha256": sha256_bytes(body),
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tgt),
                "relocations": rel_rows,
                "required_callees": [f"0x{c:x}" for c in req_callees],
                "required_strings": [s.decode("ascii") for s in req_strs],
            }
        )
    bodies_bytes = bytes(bodies)
    (HERE / "bodies.bin").write_bytes(bodies_bytes)
    payload = {
        "schema_version": 1,
        "packet": "RE-004-i3908-assets-json-struct-readers-wave2a",
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "total_bytes": len(bodies_bytes),
        "records": recs,
    }
    (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
    summary = verify_committed(HERE / "records.json", HERE / "bodies.bin")
    print(f"WROTE_OK: {summary}")


def run_self_test() -> None:
    summary = verify_committed(HERE / "records.json", HERE / "bodies.bin")
    data, fdes, text_va, text_off, text_sz, rela, read_va = load_elf_helpers()
    meta = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
    bodies = (HERE / "bodies.bin").read_bytes()
    rec0 = dict(meta["records"][0])
    body0 = bodies[rec0["offset"] : rec0["offset"] + rec0["length"]]

    rejected = 0
    # Control 1: flip a non-relocation byte in body0 (update sha to test byte-compare rejection)
    mask0 = set()
    for r in rec0["relocations"]:
        mask0.update(range(r["offset"], r["offset"] + 4))
    non_rel = next(i for i in range(len(body0)) if i not in mask0)
    mut_body = bytearray(body0)
    mut_body[non_rel] ^= 0xFF
    mut_rec = dict(rec0, body_sha256=sha256_bytes(bytes(mut_body)))
    try:
        verify_record(mut_rec, bytes(mut_body), data, fdes, rela, read_va)
        raise AssertionError("control 1 failed to reject mutated body byte")
    except ValueError:
        rejected += 1

    # Control 2: wrong FDE end extent
    mut_rec = dict(rec0, end=rec0["end"] - 1)
    try:
        verify_record(mut_rec, body0[:-1], data, fdes, rela, read_va)
        raise AssertionError("control 2 failed to reject truncated FDE extent")
    except ValueError:
        rejected += 1

    # Control 3: wrong target_body_sha256
    mut_rec = dict(rec0, target_body_sha256="0" * 64)
    try:
        verify_record(mut_rec, body0, data, fdes, rela, read_va)
        raise AssertionError("control 3 failed to reject bad target_body_sha256")
    except ValueError:
        rejected += 1

    # Control 4: invalid relocation width/bounds
    mut_rec = dict(rec0, relocations=[{"offset": len(body0) - 2, "width": 4, "kind": 2, "addend": -4}])
    try:
        verify_record(mut_rec, body0, data, fdes, rela, read_va)
        raise AssertionError("control 4 failed to reject out-of-bounds relocation")
    except ValueError:
        rejected += 1

    # Control 5: drop a required relocation (exposes 4 non-reloc bytes that differ)
    mut_rec = dict(rec0, relocations=rec0["relocations"][1:])
    try:
        verify_record(mut_rec, body0, data, fdes, rela, read_va)
        raise AssertionError("control 5 failed to reject dropped relocation")
    except ValueError:
        rejected += 1

    assert rejected == 5
    print(
        f"OK: {summary['records']} #115 assets JSON struct decoders verified "
        f"({summary['total_bytes']:,} B total, {summary['non_reloc_equal_bytes']:,} B non-reloc-equal, "
        f"{summary['raw_equal_bytes']:,} B raw-equal, {summary['relocations']} relocs, "
        f"0 non-reloc diffs, 0 mm, 0 registry deps, {rejected}/5 negative controls rejected)"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.write:
        write_artifacts()
        return
    if args.rebuild:
        built = rebuild_all()
        meta = json.loads((HERE / "records.json").read_text())
        bodies = (HERE / "bodies.bin").read_bytes()
        for rec in meta["records"]:
            start = rec["start"]
            _, body, rels = built[start]
            committed = bodies[rec["offset"] : rec["offset"] + rec["length"]]
            if body != committed:
                raise ValueError(f"rebuilt body mismatch at 0x{start:x}")
            if rels != rec["relocations"]:
                raise ValueError(f"rebuilt relocations mismatch at 0x{start:x}")
        print(f"REBUILD_OK: {len(meta['records'])} FDEs byte-identical to committed bodies.bin (empty CARGO_HOME, --offline --locked)")
    if args.self_test or not (args.write or args.rebuild):
        run_self_test()


if __name__ == "__main__":
    main()
