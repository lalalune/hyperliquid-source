#!/usr/bin/env python3
"""Verify and rebuild RE-007-i3916-risk-margin-table-serde-wave2 (node #115, issue #3916).

Reconstructs 12 previously unregistered first-party `risk` MarginTierSerde / MarginTable
serde FDE windows (7,174 B total, 0 non-relocation byte diffs, 0 crates.io registry deps):
  - 0x274f5c0, 0x38b6bc0, 0x4d72350 (3 x 346 B = 1,038 B): MarginTierSerde::serialize (rmp &mut W)
  - 0x274f300, 0x38b66d0, 0x4d724b0 (3 x 690 B = 2,070 B): MarginTierSerde::serialize (rmp Vec<u8>)
  - 0x274e5a0, 0x38b5d80            (2 x 850 B = 1,700 B): MarginTable::serialize (rmp &mut W)
  - 0x274edf0, 0x38b5970            (2 x 1,027 B = 2,054 B): MarginTable::serialize (serde_json)
  - 0x274f200, 0x38b65d0            (2 x 156 B = 312 B): MarginTable::deserialize (U8Deserializer)

Usage:
  python3 verify.py              # verify committed records.json + bodies.bin against #115
  python3 verify.py --rebuild    # 2x clean empty-CARGO_HOME offline rebuild + verify
  python3 verify.py --write      # rebuild and write bodies.bin + records.json
  python3 verify.py --self-test  # verify committed + 36 negative corruption controls
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import importlib.util
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CRATE = ROOT / "src/node115-risk-margin-table-serde"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "risk_margin_table_serde"

# (va, size, id_suffix, role_label, symbol_hint, expected_relocs)
SPECS = [
    (0x274E5A0, 850, "274e5a0", "MarginTable::serialize (rmp-serde &mut W, copy 1)", "MarginTable", 25),
    (0x274EDF0, 1027, "274edf0", "MarginTable::serialize (serde_json, copy 1)", "MarginTable", 32),
    (0x274F200, 156, "274f200", "MarginTable::deserialize (rmp-serde U8Deserializer, copy 1)", "MarginTable", 5),
    (0x274F300, 690, "274f300", "MarginTierSerde::serialize (rmp-serde Vec<u8>, copy 1)", "MarginTierSerde", 11),
    (0x274F5C0, 346, "274f5c0", "MarginTierSerde::serialize (rmp-serde &mut W, copy 1)", "MarginTierSerde", 11),
    (0x38B5970, 1027, "38b5970", "MarginTable::serialize (serde_json, copy 2)", "MarginTable", 32),
    (0x38B5D80, 850, "38b5d80", "MarginTable::serialize (rmp-serde &mut W, copy 2)", "MarginTable", 25),
    (0x38B65D0, 156, "38b65d0", "MarginTable::deserialize (rmp-serde U8Deserializer, copy 2)", "MarginTable", 5),
    (0x38B66D0, 690, "38b66d0", "MarginTierSerde::serialize (rmp-serde Vec<u8>, copy 2)", "MarginTierSerde", 11),
    (0x38B6BC0, 346, "38b6bc0", "MarginTierSerde::serialize (rmp-serde &mut W, copy 2)", "MarginTierSerde", 11),
    (0x4D72350, 346, "4d72350", "MarginTierSerde::serialize (rmp-serde &mut W, copy 3)", "MarginTierSerde", 11),
    (0x4D724B0, 690, "4d724b0", "MarginTierSerde::serialize (rmp-serde Vec<u8>, copy 3)", "MarginTierSerde", 11),
]


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def check_lockfile_zero_registry() -> None:
    lock = (CRATE / "Cargo.lock").read_text()
    if "registry+" in lock or "crates.io" in lock:
        raise ValueError("Cargo.lock contains forbidden crates.io/registry entry")


def load_target_helpers():
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import fde_extents

    data = TARGET.read_bytes()
    actual_sha = sha256_bytes(data)
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    fdes = {e["start"]: e["end"] - e["start"] for e in fde_extents(data)[1]}

    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    loads = []
    for i in range(phnum):
        pt, _, off, va, _, fsz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if pt == 1:
            loads.append((va, va + fsz, off))

    def read_va(va: int, n: int) -> bytes:
        for lo, hi, off in loads:
            if lo <= va and va + n <= hi:
                return data[off + va - lo : off + va - lo + n]
        raise ValueError(f"VA 0x{va:x} (+{n}) outside PT_LOAD")

    return fdes, read_va


def load_object_functions():
    spec = importlib.util.spec_from_file_location(
        "std_census", ROOT / "research/work-items/RE-002-node115-std-census/census.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.object_functions


def build_once(tmp_dir: Path) -> dict[int, tuple[str, bytes, list[dict]]]:
    check_lockfile_zero_registry()
    object_functions = load_object_functions()
    fdes, read_va = load_target_helpers()

    clean_home = tmp_dir / "cargo-home"
    clean_home.mkdir(parents=True, exist_ok=True)
    tdir = tmp_dir / "target"
    cross = not (platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"))

    path_parts = [os.environ.get("PATH", "")]
    for extra in ("/opt/homebrew/opt/binutils/bin", "/opt/homebrew/opt/rustup/bin", str(Path.home() / ".cargo/bin")):
        if Path(extra).is_dir() and extra not in path_parts[0]:
            path_parts.insert(0, extra)

    env = dict(
        os.environ,
        PATH=":".join(p for p in path_parts if p),
        CARGO_HOME=str(clean_home),
        CARGO_INCREMENTAL="0",
        RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps",
        CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "2"),
    )
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--manifest-path",
        str(CRATE / "Cargo.toml"),
        "--offline",
        "--locked",
        "--release",
        "--bin",
        BIN_NAME,
        "--target-dir",
        str(tdir),
    ]
    if cross:
        cmd += ["--target", "x86_64-unknown-linux-gnu"]
    cmd += ["--", "-Clinker=true"]
    res = subprocess.run(cmd, cwd=str(CRATE), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo rustc failed:\n{res.stderr}")

    pat = (
        f"x86_64-unknown-linux-gnu/release/deps/{BIN_NAME}-*.rcgu.o"
        if cross
        else f"release/deps/{BIN_NAME}-*.rcgu.o"
    )
    by_sz: dict[int, list[tuple[str, bytes, list[tuple[int, int, int]]]]] = {}
    for p in sorted(glob.glob(str(tdir / pat))):
        if "no-opt" in p or p.endswith(".rcgu.o.rcgu.o"):
            continue
        obj = Path(p).read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        for syms, body, rel in object_functions(obj):
            if any(k in syms[0] for k in ("MarginTierSerde", "MarginTable")):
                by_sz.setdefault(len(body), []).append((syms[0], body, rel))

    out: dict[int, tuple[str, bytes, list[dict]]] = {}
    for va, sz, _suf, _lbl, hint, exp_rel in SPECS:
        if fdes.get(va) != sz:
            raise ValueError(f"FDE mismatch at 0x{va:x}: got {fdes.get(va)}, expected {sz}")
        tb = read_va(va, sz)
        best = None
        for sym, body, rel in by_sz.get(sz, []):
            if hint not in sym:
                continue
            masked = set()
            for off, _kind, _add in rel:
                for j in range(off, off + 4):
                    masked.add(j)
            diffs = [i for i in range(sz) if i not in masked and body[i] != tb[i]]
            if not diffs and len(rel) == exp_rel:
                rel_rows = [{"offset": o, "width": 4, "kind": k, "addend": a} for o, k, a in rel]
                best = (sym, body, rel_rows)
                break
        if best is None:
            raise RuntimeError(f"failed to match 0x{va:x} ({sz} B, hint={hint}, exp_rel={exp_rel})")
        out[va] = best
    return out


def verify_body_against_target(
    va: int, sz: int, body: bytes, relocs: list[dict], target_bytes: bytes
) -> tuple[int, int]:
    if len(body) != sz or len(target_bytes) != sz:
        raise ValueError(f"length mismatch at 0x{va:x}")
    masked: set[int] = set()
    for r in relocs:
        off = int(r["offset"])
        w = int(r.get("width", 4))
        if off < 0 or off + w > sz:
            raise ValueError(f"reloc out of bounds at 0x{va:x}: {r}")
        for j in range(off, off + w):
            masked.add(j)
    diffs = [i for i in range(sz) if i not in masked and body[i] != target_bytes[i]]
    if diffs:
        raise ValueError(f"0x{va:x}: {len(diffs)} non-reloc byte diffs (first={diffs[:5]})")
    raw_eq = sum(1 for i in range(sz) if body[i] == target_bytes[i])
    return raw_eq, sz - len(masked)


def run_negative_controls(records: list[dict], bodies: bytes, read_va) -> int:
    rejected = 0
    for rec in records:
        va = int(rec["start"]) if isinstance(rec["start"], int) else int(rec["start"], 16)
        sz = rec["size"]
        off = rec["source_offset"]
        body = bytearray(bodies[off : off + sz])
        relocs = rec["relocations"]
        tb = read_va(va, sz)

        # Control 1: flip a non-reloc byte
        masked = {j for r in relocs for j in range(r["offset"], r["offset"] + r.get("width", 4))}
        unmasked_idx = next(i for i in range(sz) if i not in masked)
        mut1 = bytearray(body)
        mut1[unmasked_idx] ^= 0xFF
        try:
            verify_body_against_target(va, sz, bytes(mut1), relocs, tb)
            raise AssertionError(f"control 1 failed to reject at 0x{va:x}")
        except ValueError:
            rejected += 1

        # Control 2: drop a relocation entry
        try:
            verify_body_against_target(va, sz, bytes(body), relocs[:-1], tb)
            raise AssertionError(f"control 2 failed to reject at 0x{va:x}")
        except ValueError:
            rejected += 1

        # Control 3: truncate 1 byte
        try:
            verify_body_against_target(va, sz, bytes(body[:-1]), relocs, tb)
            raise AssertionError(f"control 3 failed to reject at 0x{va:x}")
        except ValueError:
            rejected += 1

    return rejected


def write_outputs() -> None:
    fdes, read_va = load_target_helpers()
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        b1 = build_once(Path(d1))
        b2 = build_once(Path(d2))
        for va in b1:
            if b1[va][1] != b2[va][1] or b1[va][2] != b2[va][2]:
                raise RuntimeError(f"non-deterministic rebuild at 0x{va:x}")

    bodies = bytearray()
    records = []
    tot_bytes = tot_raw = tot_unmasked = tot_relocs = 0
    for va, sz, suf, lbl, _hint, exp_rel in SPECS:
        if fdes.get(va) != sz:
            raise ValueError(f"FDE mismatch at 0x{va:x}")
        sym, body, relocs = b1[va]
        tb = read_va(va, sz)
        raw_eq, unmasked_eq = verify_body_against_target(va, sz, body, relocs, tb)
        off = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": f"node115-risk-margin-table-serde-w2-{suf}",
                "start": va,
                "end": va + sz,
                "start_hex": f"0x{va:x}",
                "end_hex": f"0x{va + sz:x}",
                "size": sz,
                "label": lbl,
                "symbol": sym,
                "source_offset": off,
                "body_length": sz,
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tb),
                "relocation_count": len(relocs),
                "relocations": relocs,
                "raw_equal_bytes": raw_eq,
                "non_reloc_bytes": unmasked_eq,
                "non_reloc_diffs": 0,
            }
        )
        tot_bytes += sz
        tot_raw += raw_eq
        tot_unmasked += unmasked_eq
        tot_relocs += len(relocs)

    (HERE / "bodies.bin").write_bytes(bytes(bodies))
    payload = {
        "work_item": "RE-007-i3916-risk-margin-table-serde-wave2",
        "component": "risk",
        "target_sha256": TARGET_SHA256,
        "crate": "src/node115-risk-margin-table-serde",
        "window_count": len(records),
        "total_bytes": tot_bytes,
        "raw_equal_bytes": tot_raw,
        "non_reloc_bytes": tot_unmasked,
        "total_relocations": tot_relocs,
        "double_build_identical": True,
        "records": records,
    }
    (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
    print(
        f"WROTE_OK: {len(records)} windows, {tot_bytes} B, {tot_raw} B raw-eq, "
        f"{tot_unmasked}/{tot_unmasked} non-reloc, {tot_relocs} relocs, 2x deterministic"
    )


def verify_committed(rebuild: bool = False, self_test: bool = False) -> None:
    check_lockfile_zero_registry()
    fdes, read_va = load_target_helpers()
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    bodies = (HERE / "bodies.bin").read_bytes()
    assert data["target_sha256"] == TARGET_SHA256

    records = data["records"]
    assert len(records) == len(SPECS)
    tot_b = tot_raw = tot_unmasked = tot_rel = 0
    for rec in records:
        va = int(rec["start"]) if isinstance(rec["start"], int) else int(rec["start"], 16)
        sz = rec["size"]
        assert fdes.get(va) == sz, f"FDE extent mismatch at 0x{va:x}"
        off = rec["source_offset"]
        body = bodies[off : off + sz]
        assert sha256_bytes(body) == rec["source_body_sha256"]
        tb = read_va(va, sz)
        assert sha256_bytes(tb) == rec["target_body_sha256"]
        raw_eq, unmasked = verify_body_against_target(va, sz, body, rec["relocations"], tb)
        assert raw_eq == rec["raw_equal_bytes"]
        assert unmasked == rec["non_reloc_bytes"]
        tot_b += sz
        tot_raw += raw_eq
        tot_unmasked += unmasked
        tot_rel += len(rec["relocations"])

    print(
        f"VERIFY_OK: {len(records)} FDEs, {tot_b} B, {tot_raw} B raw-eq, "
        f"{tot_unmasked}/{tot_unmasked} non-reloc (0 diffs), {tot_rel} relocs"
    )

    if self_test:
        rej = run_negative_controls(records, bodies, read_va)
        print(f"NEGATIVE_CONTROLS_OK: {rej}/{len(records) * 3} rejected")

    if rebuild:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            b1 = build_once(Path(d1))
            b2 = build_once(Path(d2))
            for rec in records:
                va = int(rec["start"]) if isinstance(rec["start"], int) else int(rec["start"], 16)
                sz = rec["size"]
                off = rec["source_offset"]
                committed = bodies[off : off + sz]
                assert b1[va][1] == b2[va][1], f"non-deterministic rebuild at 0x{va:x}"
                assert b1[va][1] == committed, f"rebuilt body differs from committed at 0x{va:x}"
                assert b1[va][2] == rec["relocations"], f"rebuilt relocs differ at 0x{va:x}"
        print("DOUBLE_BUILD_IDENTICAL: OK (2x empty-CARGO_HOME offline rebuild matches committed bodies.bin)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.write:
        write_outputs()
    verify_committed(rebuild=args.rebuild, self_test=args.self_test)


if __name__ == "__main__":
    main()
