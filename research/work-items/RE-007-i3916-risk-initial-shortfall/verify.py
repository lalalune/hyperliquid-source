#!/usr/bin/env python3
"""Verify and rebuild RE-007-i3916-risk-initial-shortfall (node #115, issue #3916).

Eliminates extent mismatch `node115-risk-available-margin-shortfall-3bebd70` by matching
the complete #115 .eh_frame FDE `0x3bebd70..0x3bec0f2` (898 B) with 0 non-relocation byte
diffs, 17 ELF relocations (68 B), 830/830 non-relocation bytes equal (100.00%), 0 external
crates, 2x deterministic empty-CARGO_HOME offline rebuild, and 3 negative controls.

Usage:
  python3 verify.py              # verify committed bodies.bin + records.json against #115
  python3 verify.py --write      # 2x clean empty-CARGO_HOME rebuild and write bodies.bin + records.json
  python3 verify.py --rebuild    # 2x clean empty-CARGO_HOME rebuild and assert equality with committed
  python3 verify.py --self-test  # verify committed + 3 negative corruption controls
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
CRATE = ROOT / "src/node115-risk-initial-shortfall"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "risk_initial_shortfall"

VA = 0x3BEBD70
SIZE = 898
EXPECTED_RELOCS = 17


def _strict_object_pairs_211_2004(pairs):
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


def build_once(tmp_dir: Path) -> tuple[str, bytes, list[dict]]:
    check_lockfile_zero_registry()
    object_functions = load_object_functions()
    fdes, read_va = load_target_helpers()
    if fdes.get(VA) != SIZE:
        raise ValueError(f"FDE mismatch at 0x{VA:x}: got {fdes.get(VA)}, expected {SIZE}")
    tb = read_va(VA, SIZE)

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
        f"x86_64-unknown-linux-gnu/release/deps/{BIN_NAME}-*.margin-*.rcgu.o.rcgu.o"
        if cross
        else f"release/deps/{BIN_NAME}-*.margin-*.rcgu.o.rcgu.o"
    )
    for p in sorted(glob.glob(str(tdir / pat))):
        obj = Path(p).read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        for syms, body, rel in object_functions(obj):
            if "initial_shortfall" in syms[0] and len(body) == SIZE:
                masked = {j for o, _k, _a in rel for j in range(o, o + 4)}
                diffs = [i for i in range(SIZE) if i not in masked and body[i] != tb[i]]
                if not diffs and len(rel) == EXPECTED_RELOCS:
                    rel_rows = [{"offset": o, "width": 4, "kind": k, "addend": a} for o, k, a in rel]
                    return syms[0], body, rel_rows
    raise RuntimeError("failed to match 0x3bebd70 (898 B) with 0 non-reloc diffs")


def verify_body_against_target(body: bytes, relocs: list[dict], tb: bytes) -> tuple[int, int]:
    if len(body) != SIZE or len(tb) != SIZE:
        raise ValueError(f"length mismatch: body={len(body)} target={len(tb)}")
    masked: set[int] = set()
    for r in relocs:
        off = int(r["offset"])
        w = int(r.get("width", 4))
        if off < 0 or off + w > SIZE:
            raise ValueError(f"reloc out of bounds: {r}")
        for j in range(off, off + w):
            masked.add(j)
    diffs = [i for i in range(SIZE) if i not in masked and body[i] != tb[i]]
    if diffs:
        raise ValueError(f"0x{VA:x}: {len(diffs)} non-reloc diffs (first={diffs[:5]})")
    raw_eq = sum(1 for i in range(SIZE) if body[i] == tb[i])
    return raw_eq, SIZE - len(masked)


def run_negative_controls(body: bytes, relocs: list[dict], tb: bytes) -> int:
    rejected = 0
    masked = {j for r in relocs for j in range(r["offset"], r["offset"] + r.get("width", 4))}
    free_idx = next(i for i in range(SIZE) if i not in masked)

    mut = bytearray(body)
    mut[free_idx] ^= 0xFF
    try:
        verify_body_against_target(bytes(mut), relocs, tb)
        raise AssertionError("control 1 failed to reject")
    except ValueError:
        rejected += 1

    try:
        verify_body_against_target(body, relocs[:-1], tb)
        raise AssertionError("control 2 failed to reject")
    except ValueError:
        rejected += 1

    try:
        verify_body_against_target(body[:-1], relocs, tb)
        raise AssertionError("control 3 failed to reject")
    except ValueError:
        rejected += 1

    return rejected


def write_outputs() -> None:
    fdes, read_va = load_target_helpers()
    assert fdes.get(VA) == SIZE
    tb = read_va(VA, SIZE)
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        s1, b1, r1 = build_once(Path(d1))
        _s2, b2, r2 = build_once(Path(d2))
        if b1 != b2 or r1 != r2:
            raise RuntimeError("non-deterministic rebuild")

    raw_eq, unmasked = verify_body_against_target(b1, r1, tb)
    (HERE / "bodies.bin").write_bytes(b1)
    payload = {
        "work_item": "RE-007-i3916-risk-initial-shortfall",
        "component": "risk",
        "target_sha256": TARGET_SHA256,
        "crate": "src/node115-risk-initial-shortfall",
        "window_count": 1,
        "total_bytes": SIZE,
        "raw_equal_bytes": raw_eq,
        "non_reloc_bytes": unmasked,
        "total_relocations": len(r1),
        "double_build_identical": True,
        "records": [
            {
                "id": "node115-risk-available-margin-shortfall-3bebd70",
                "start": VA,
                "end": VA + SIZE,
                "start_hex": f"0x{VA:x}",
                "end_hex": f"0x{VA + SIZE:x}",
                "size": SIZE,
                "label": "UserState::initial_shortfall: cross and underwater isolated initial-margin shortfall fold (0x3bebd70)",
                "symbol": s1,
                "source_offset": 0,
                "body_length": SIZE,
                "source_body_sha256": sha256_bytes(b1),
                "target_body_sha256": sha256_bytes(tb),
                "relocation_count": len(r1),
                "relocations": r1,
                "raw_equal_bytes": raw_eq,
                "non_reloc_bytes": unmasked,
                "non_reloc_diffs": 0,
            }
        ],
    }
    (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
    print(f"WROTE_OK: 1 window (0x{VA:x}), {SIZE} B, {raw_eq} B raw-eq, {unmasked}/{unmasked} non-reloc, {len(r1)} relocs, 2x deterministic")


def verify_committed(rebuild: bool = False, self_test: bool = False) -> None:
    check_lockfile_zero_registry()
    fdes, read_va = load_target_helpers()
    assert fdes.get(VA) == SIZE
    tb = read_va(VA, SIZE)
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_211_2004)
    assert doc["target_sha256"] == TARGET_SHA256
    rec = doc["records"][0]
    body = (HERE / "bodies.bin").read_bytes()
    assert sha256_bytes(body) == rec["source_body_sha256"]
    assert sha256_bytes(tb) == rec["target_body_sha256"]
    raw_eq, unmasked = verify_body_against_target(body, rec["relocations"], tb)
    assert raw_eq == rec["raw_equal_bytes"]
    assert unmasked == rec["non_reloc_bytes"]
    print(f"VERIFY_OK: 0x{VA:x} {SIZE} B, {raw_eq} B raw-eq, {unmasked}/{unmasked} non-reloc (0 diffs), {len(rec['relocations'])} relocs")

    if self_test:
        rej = run_negative_controls(body, rec["relocations"], tb)
        print(f"NEGATIVE_CONTROLS_OK: {rej}/3 rejected")

    if rebuild:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            _s1, b1, r1 = build_once(Path(d1))
            _s2, b2, r2 = build_once(Path(d2))
            assert b1 == b2 == body and r1 == r2 == rec["relocations"]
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
