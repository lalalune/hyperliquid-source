#!/usr/bin/env python3
"""Offline verifier and generator for RE-009-i3910-storage-const-hex-reference-fixes.

Rebuilds 6 Node #115 windows (2,795 B, 64 non-cell + 2 cell = 66 relocation fields)
from a self-contained `#![forbid(unsafe_code)]` Rust workspace using 100% repo-vendored
crates plus the repository-archived `const-hex-1.14.0.crate` (SHA-256 verified),
under `rustc +1.95.0 --offline --locked` with an empty `CARGO_HOME`.

Fixes error #4 from RE-009-i3910-storage-reference-check/README.md (const-hex 1.14.0
387-byte `encode_inner` at 0x4592490 in both 0x38dc850 and 0x3916360) plus 6 further
stand-in/codegen callee diffs across 0x38dc850 and 0x3916360:
  - 0x38dc850 (1,101 B): 21/26 -> 26/26 (100.00%, 0 diffs)
  - 0x3916360 (  441 B):  8/12 -> 11/12 (+3 fixed: 0x4592490, 0x4199e30, 0x43cd0e0)
  - 0x4592490 (  387 B): 11/11 (+1 cell, 100.00%, const-hex 1.14.0 encode_inner)
  - 0x3d3f240 (  239 B):  5/5  (+1 cell, 100.00%, FixedBytes<32>::serialize)
  - 0x38f6c90 (  206 B):  5/5  (100.00%, drop_in_place<std::io::error::Error>)
  - 0x43cd0e0 (  421 B):  6/6  (100.00%, core::fmt::num::<impl Debug for u64/usize>::fmt)

Modes:
  verify.py --check                   clean rebuild + full verification + Rust tests + controls
  verify.py --check --double-build    also assert second independent clean rebuild is bit-identical
  verify.py --generate                rebuild and write records.json, bodies.bin, MANIFEST.sha256
  verify.py --lock                    generate harness/Cargo.lock offline from repo vendor pool
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE / "harness"
REF_CHECK_DIR = HERE.parent / "RE-009-i3910-storage-reference-check"
WAVE3_DIR = HERE.parent / "RE-009-node115-storage-4of4-dec24-raw-equal-wave3"
CONST_HEX_114_CRATE = (
    HERE.parent
    / "RE-002-i11387-const-hex-release-ambiguity"
    / "sources"
    / "const-hex-1.14.0.crate"
)
CONST_HEX_114_SHA256 = "4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c"
CONST_HEX_120_DIR = ROOT / "src" / "node115-db" / "vendor" / "const-hex-1.20.0"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_REL = "artifacts/node/115/hl-node"

sys.path[:0] = [str(ROOT / "tools"), str(REF_CHECK_DIR), str(WAVE3_DIR)]
import byte_progress  # noqa: E402
import refs  # noqa: E402
import placer  # noqa: E402

VENDOR_SEARCH_ROOTS = [
    "src/node-runtime/vendor",
    "src/node115-db/vendor",
    "src/node115-base/vendor",
    "src/node115-consensus/vendor",
    "src/node115-assets/vendor",
    "src/node115-l1-block-number-precompile/vendor",
    "src/node115-risk-outcome-rmp/vendor",
    "src/node115-risk-spot-keyed-refresh/vendor",
    "src/node115-transient-rollback-branches/physical/vendor",
    "src/hl-node/vendor",
    "src/net-utils/vendor",
]

WINDOW_SPECS = [
    {
        "start": 0x38DC850,
        "bytes": 1101,
        "id": "node115-storage-ref-fix-contract-frame-38dc850",
        "label": "Contract journal JSON framing and record handoff (const-hex 1.14.0 + FixedBytes + Liner::line + io::Error drop + Debug::fmt)",
        "baseline_96d33eee31_equal": 21,
        "expected_equal": 26,
        "expected_cell": 0,
        "expected_non_cell": 26,
    },
    {
        "start": 0x38F6C90,
        "bytes": 206,
        "id": "node115-storage-ref-fix-io-error-drop-38f6c90",
        "label": "core::ptr::drop_in_place<std::io::error::Error> (206 B, ThinLTO jemalloc)",
        "baseline_96d33eee31_equal": None,
        "expected_equal": 5,
        "expected_cell": 0,
        "expected_non_cell": 5,
    },
    {
        "start": 0x3916360,
        "bytes": 441,
        "id": "node115-storage-ref-fix-stored-code-ser-3916360",
        "label": "StoredCode::serialize MessagePack/hex encoder (const-hex 1.14.0 + serialize_bytes 332 B + Debug::fmt)",
        "baseline_96d33eee31_equal": 8,
        "expected_equal": 11,
        "expected_cell": 0,
        "expected_non_cell": 12,
    },
    {
        "start": 0x3D3F240,
        "bytes": 239,
        "id": "node115-storage-ref-fix-fixedbytes32-ser-3d3f240",
        "label": "alloy_primitives::bits::serde::<impl Serialize for FixedBytes<32>>::serialize (239 B)",
        "baseline_96d33eee31_equal": None,
        "expected_equal": 5,
        "expected_cell": 1,
        "expected_non_cell": 5,
    },
    {
        "start": 0x43CD0E0,
        "bytes": 421,
        "id": "node115-storage-ref-fix-num-debug-fmt-43cd0e0",
        "label": "core::fmt::num::<impl Debug for u64/usize>::fmt (421 B, ThinLTO)",
        "baseline_96d33eee31_equal": None,
        "expected_equal": 6,
        "expected_cell": 0,
        "expected_non_cell": 6,
    },
    {
        "start": 0x4592490,
        "bytes": 387,
        "id": "node115-storage-ref-fix-const-hex-encode-inner-4592490",
        "label": "const_hex::encode_inner (const-hex 1.14.0, 387 B)",
        "baseline_96d33eee31_equal": None,
        "expected_equal": 11,
        "expected_cell": 1,
        "expected_non_cell": 11,
    },
]
SPEC_BY_START = {w["start"]: w for w in WINDOW_SPECS}
WANTED_STARTS = [w["start"] for w in WINDOW_SPECS]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def cargo_cmd() -> list[str]:
    rustup = shutil.which("rustup")
    if rustup:
        return [rustup, "run", "1.95.0", "cargo"]
    cargo = shutil.which("cargo")
    require(bool(cargo), "cargo not found")
    return [cargo]


def rustc_version() -> str:
    rustup = shutil.which("rustup")
    cmd = [rustup, "run", "1.95.0", "rustc", "--version"] if rustup else ["rustc", "--version"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return res.stdout.splitlines()[0].strip()


def select_c_compiler(env: dict[str, str]) -> None:
    """Avoid GCC 16 ICE on vendored jemalloc C sources while keeping Ubuntu GCC default."""
    if env.get("CC"):
        return
    gcc = shutil.which("gcc")
    clang = shutil.which("clang")
    if gcc and clang:
        out = subprocess.run([gcc, "-dumpversion"], capture_output=True, text=True, check=False)
        if out.returncode == 0:
            m = re.match(r"(\d+)", out.stdout.strip())
            if m and int(m.group(1)) >= 16:
                env["CC"] = clang


def strip_unused_proptest_dep(cargo_toml_text: str) -> str:
    """Remove only the unused optional proptest dependency lines from const-hex 1.14.0 Cargo.toml.

    No `.rs` file in const-hex-1.14.0 is modified; only optional proptest metadata is stripped
    so Cargo offline resolution succeeds without vendoring proptest/getrandom-0.4.
    """
    out_lines: list[str] = []
    skip_section = False
    for line in cargo_toml_text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("["):
            skip_section = stripped.startswith("[dependencies.proptest]") or stripped.startswith(
                "[dev-dependencies"
            )
        if skip_section:
            continue
        if "proptest" in line:
            continue
        out_lines.append(line)
    return "".join(out_lines)


def prepare_vendor_pool(work_dir: Path, include_const_hex_120: bool = False) -> tuple[Path, Path]:
    """Assemble a clean Cargo directory source named `vendor/` strictly from repo files.

    Named `vendor/` so `refs.path_tail()` normalizes vendored panic locations identically
    to Node #115 (`const-hex/src/lib.rs`, `bytes/src/bytes.rs`, etc.).
    """
    vendor_dir = work_dir / "vendor"
    cargo_home = work_dir / "cargo_home"
    vendor_dir.mkdir(parents=True, exist_ok=True)
    cargo_home.mkdir(parents=True, exist_ok=True)

    # Link all repo-vendored crates (first match wins, skipping const-hex-1.20.0 unless requested).
    for rel_root in VENDOR_SEARCH_ROOTS:
        vroot = ROOT / rel_root
        require(vroot.is_dir(), f"missing repo vendor root: {rel_root}")
        for entry in sorted(vroot.iterdir()):
            if not entry.is_dir():
                continue
            name = entry.name
            if name == "const-hex-1.20.0" and not include_const_hex_120:
                continue
            dst = vendor_dir / name
            if not dst.exists():
                if (entry / ".cargo-checksum.json").is_file():
                    dst.symlink_to(entry.resolve())
                elif (entry / "Cargo.toml").is_file():
                    dst.mkdir(parents=True, exist_ok=True)
                    for child in entry.iterdir():
                        (dst / child.name).symlink_to(child.resolve())
                    (dst / ".cargo-checksum.json").write_text('{"files":{}}\n', encoding="utf-8")

    if include_const_hex_120:
        require(CONST_HEX_120_DIR.is_dir(), f"missing {CONST_HEX_120_DIR}")
        dst120 = vendor_dir / "const-hex-1.20.0"
        if not dst120.exists():
            if (CONST_HEX_120_DIR / ".cargo-checksum.json").is_file():
                dst120.symlink_to(CONST_HEX_120_DIR.resolve())
            else:
                dst120.mkdir(parents=True, exist_ok=True)
                for child in CONST_HEX_120_DIR.iterdir():
                    (dst120 / child.name).symlink_to(child.resolve())
                (dst120 / ".cargo-checksum.json").write_text('{"files":{}}\n', encoding="utf-8")

    # Unpack const-hex-1.14.0.crate from the repository archive after verifying SHA-256.
    require(CONST_HEX_114_CRATE.is_file(), f"missing {CONST_HEX_114_CRATE}")
    actual_sha = sha256_file(CONST_HEX_114_CRATE)
    require(
        actual_sha == CONST_HEX_114_SHA256,
        f"const-hex-1.14.0.crate sha256 mismatch: {actual_sha} != {CONST_HEX_114_SHA256}",
    )
    ch_dir = vendor_dir / "const-hex-1.14.0"
    with tarfile.open(CONST_HEX_114_CRATE, "r:gz") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            require(
                not rel.is_absolute() and ".." not in rel.parts and rel.parts[0] == "const-hex-1.14.0",
                f"unsafe tar entry: {member.name}",
            )
        tf.extractall(vendor_dir)
    require(ch_dir.is_dir(), "failed to extract const-hex-1.14.0")
    ch_toml = ch_dir / "Cargo.toml"
    ch_toml.write_text(strip_unused_proptest_dep(ch_toml.read_text(encoding="utf-8")), encoding="utf-8")
    (ch_dir / ".cargo-checksum.json").write_text('{"files":{}}\n', encoding="utf-8")

    # Configure empty CARGO_HOME to use ONLY this local directory source.
    (cargo_home / "config.toml").write_text(
        "[source.crates-io]\n"
        'replace-with = "repo-vendor"\n\n'
        "[source.repo-vendor]\n"
        f'directory = "{vendor_dir}"\n',
        encoding="utf-8",
    )
    return vendor_dir, cargo_home


def normalize_compiled(ref: dict) -> dict:
    out = copy.deepcopy(ref)
    if "location" in out:
        path, line, col = out["location"]
        out["location"] = [refs.path_tail(path), line, col]
    if "function" in out:
        out["function"] = refs.plain(out["function"])
    return out


def build_workspace(
    manifest_path: Path,
    target_dir: Path,
    cargo_home: Path,
    locked: bool = True,
    extra_args: list[str] | None = None,
) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    select_c_compiler(env)

    cmd = cargo_cmd() + [
        "build",
        "-j4",
        "--release",
        "--offline",
        "--manifest-path",
        str(manifest_path),
    ]
    if locked:
        cmd.append("--locked")
    if extra_args:
        cmd.extend(extra_args)
    subprocess.run(cmd, env=env, check=True)
    return target_dir / "release" / "deps"


def run_rust_unit_tests(manifest_path: Path, target_dir: Path, cargo_home: Path) -> None:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    select_c_compiler(env)
    cmd = cargo_cmd() + [
        "test",
        "-j4",
        "--release",
        "--offline",
        "--locked",
        "--bins",
        "--manifest-path",
        str(manifest_path),
    ]
    subprocess.run(cmd, env=env, check=True)


def grade_deps(deps_dir: Path, target: refs.Target, library, wanted: list[int]) -> list[dict]:
    rows = refs.windows(deps_dir, target, wanted, library)
    for r in rows:
        r["harness"] = "storage-const-hex-reference-fixes"
    return refs.best(rows)


def assemble_records_and_bodies(graded: list[dict], target: refs.Target) -> tuple[dict, bytes]:
    require(len(graded) == len(WINDOW_SPECS), f"expected {len(WINDOW_SPECS)} windows, got {len(graded)}")
    bodies = bytearray()
    records = []
    totals: Counter[str] = Counter()

    for row in graded:
        start = int(row["start"], 16)
        spec = SPEC_BY_START[start]
        length = int(row["bytes"])
        require(length == spec["bytes"], f"{start:#x}: size {length} != {spec['bytes']}")
        fde = target.elf.fdes.get(start)
        require(fde is not None and fde["end"] - start == length, f"{start:#x}: FDE mismatch")

        target_body = target.elf.body(start, length)
        fields_out = []
        relocs_for_bp = []
        class_counts: Counter[str] = Counter()

        for f in row["fields"]:
            off = int(f["offset"])
            kind = int(f["kind"])
            delta = int(f["delta"])
            to, imported = target.destination(start, off, kind, delta)
            require((imported or hex(to)) == f["to"], f"{start:#x}+{off:#x}: destination mismatch")
            have = refs.judge(target, start, f)
            require(have == f["class"], f"{start:#x}+{off:#x}: class {f['class']} != {have}")
            class_counts[have] += 1
            totals[have] += 1
            fields_out.append(
                {
                    "offset": off,
                    "kind": kind,
                    "width": 4,
                    "delta": delta,
                    "addend": delta - 4,
                    "to": f["to"],
                    "class": have,
                    "compiled": normalize_compiled(f["compiled"]),
                }
            )
            relocs_for_bp.append({"offset": off, "width": 4, "kind": kind, "addend": delta - 4})

        # Masked compiled body: target bytes with relocation slots zeroed, hashed against row["sha256"].
        masked_body = bytearray(target_body)
        for f in fields_out:
            masked_body[f["offset"] : f["offset"] + 4] = b"\x00\x00\x00\x00"
        masked_bytes = bytes(masked_body)
        masked_sha = sha256_bytes(masked_bytes)
        require(masked_sha == row["sha256"], f"{start:#x}: masked sha256 mismatch")

        cmp_res = byte_progress.compare(target_body, masked_bytes, relocs_for_bp)
        require(
            cmp_res["relocation_qualified"] and not cmp_res["non_relocation_difference_offsets"],
            f"{start:#x}: non_relocation_difference_offsets={cmp_res['non_relocation_difference_offsets']}",
        )

        equal_count = sum(class_counts[c] for c in refs.SAME)
        cell_count = class_counts["cell"]
        non_cell_count = len(fields_out) - cell_count
        require(
            equal_count == spec["expected_equal"],
            f"{start:#x}: expected {spec['expected_equal']} equal refs, got {equal_count} ({dict(class_counts)})",
        )
        require(
            cell_count == spec["expected_cell"],
            f"{start:#x}: expected {spec['expected_cell']} cell refs, got {cell_count}",
        )
        require(
            non_cell_count == spec["expected_non_cell"],
            f"{start:#x}: expected {spec['expected_non_cell']} non-cell refs, got {non_cell_count}",
        )

        source_offset = len(bodies)
        bodies.extend(masked_bytes)
        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "start": start,
                "end": start + length,
                "bytes": length,
                "source_offset": source_offset,
                "source_body_sha256": masked_sha,
                "target_body_sha256": sha256_bytes(target_body),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "non_reloc_diff_bytes": len(cmp_res["non_relocation_difference_offsets"]),
                "symbol": refs.plain(row["symbol"]),
                "equal_refs": equal_count,
                "non_cell_refs": non_cell_count,
                "cell_refs": cell_count,
                "baseline_96d33eee31_equal": spec["baseline_96d33eee31_equal"],
                "class_counts": dict(sorted(class_counts.items())),
                "fields": fields_out,
            }
        )

    total_equal = sum(totals[c] for c in refs.SAME)
    total_cell = totals["cell"]
    total_fields = sum(totals.values())
    total_non_cell = total_fields - total_cell
    full_windows = sum(1 for r in records if r["equal_refs"] == r["non_cell_refs"])

    payload = {
        "schema_version": 1,
        "packet": "RE-009-i3910-storage-const-hex-reference-fixes",
        "target_binary": NODE_REL,
        "target_sha256": TARGET_SHA256,
        "const_hex_114_crate_sha256": CONST_HEX_114_SHA256,
        "rustc_version": rustc_version(),
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "summary": {
            "windows": len(records),
            "bytes": sum(r["bytes"] for r in records),
            "total_fields": total_fields,
            "equal_refs": total_equal,
            "non_cell_refs": total_non_cell,
            "cell_refs": total_cell,
            "full_non_cell_windows": full_windows,
            "class_counts": dict(sorted(totals.items())),
        },
        "windows": records,
    }
    return payload, bytes(bodies)


def verify_records_against_target(payload: dict, bodies: bytes, target: refs.Target) -> None:
    require(payload["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    require(sha256_bytes(bodies) == payload["bodies_sha256"], "bodies_sha256 mismatch")
    require(len(payload["windows"]) == len(WINDOW_SPECS), "window count mismatch")
    for rec in payload["windows"]:
        start = rec["start"]
        length = rec["bytes"]
        fde = target.elf.fdes.get(start)
        require(fde is not None and fde["end"] - start == length, f"{start:#x}: bad FDE")
        off = rec["source_offset"]
        chunk = bodies[off : off + length]
        require(len(chunk) == length, f"{start:#x}: truncated body")
        require(sha256_bytes(chunk) == rec["source_body_sha256"], f"{start:#x}: body sha256 mismatch")
        target_body = target.elf.body(start, length)
        relocs = [
            {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
            for f in rec["fields"]
        ]
        cmp_res = byte_progress.compare(target_body, chunk, relocs)
        require(
            cmp_res["relocation_qualified"] and not cmp_res["non_relocation_difference_offsets"],
            f"{start:#x}: non_relocation_difference_offsets != []",
        )
        for f in rec["fields"]:
            to, imported = target.destination(start, f["offset"], f["kind"], f["delta"])
            require((imported or hex(to)) == f["to"], f"{start:#x}+{f['offset']:#x}: bad destination")
            have = refs.judge(target, start, f)
            require(have == f["class"], f"{start:#x}+{f['offset']:#x}: class {f['class']} != {have}")


def run_compiled_negative_controls(target: refs.Target, library) -> dict[str, str]:
    results: dict[str, str] = {}

    # Control 1: neg_const_hex_120 — swap const-hex 1.14.0 -> repo-vendored const-hex 1.20.0.
    with tempfile.TemporaryDirectory(prefix="hl115_ch_neg120_") as td:
        tmp = Path(td)
        _, cargo_home = prepare_vendor_pool(tmp, include_const_hex_120=True)
        ws_copy = tmp / "harness"
        shutil.copytree(HARNESS, ws_copy)
        for member in ("frame_probe", "code_probe"):
            p = ws_copy / member / "Cargo.toml"
            txt = p.read_text(encoding="utf-8")
            require('const-hex = "=1.14.0"' in txt, f"const-hex pin missing in {member}")
            p.write_text(txt.replace('const-hex = "=1.14.0"', 'const-hex = "=1.20.0"'), encoding="utf-8")
        # Update only const-hex in the scratch Cargo.lock offline.
        env = os.environ.copy()
        env["CARGO_HOME"] = str(cargo_home)
        subprocess.run(
            cargo_cmd()
            + [
                "update",
                "--offline",
                "--manifest-path",
                str(ws_copy / "Cargo.toml"),
                "-p",
                "const-hex",
                "--precise",
                "1.20.0",
            ],
            env=env,
            check=True,
        )
        deps = build_workspace(ws_copy / "Cargo.toml", tmp / "target", cargo_home, locked=True)
        graded = {int(r["start"], 16): r for r in grade_deps(deps, target, library, WANTED_STARTS)}
        require(0x4592490 not in graded, "neg_const_hex_120 unexpectedly matched 0x4592490 (387 B)")
        parts = ["0x4592490=absent"]
        for va, field_off in ((0x38DC850, 0x163), (0x3916360, 0x89)):
            if va not in graded:
                parts.append(f"{va:#x}=window_absent")
            else:
                fld = next(f for f in graded[va]["fields"] if f["offset"] == field_off)
                require(
                    fld["class"] == "other" and fld["compiled"].get("size") == 171,
                    f"neg_const_hex_120 {va:#x}+{field_off:#x}: expected other/171B, got {fld['class']}/{fld['compiled']}",
                )
                parts.append(f"{va:#x}+{field_off:#x}=other(171B)")
        results["neg_const_hex_120"] = f"REJECTED ({'; '.join(parts)})"

    # Control 2: neg_line_stub — replace Liner::line (0x14c37f0) with a stand-in stub.
    with tempfile.TemporaryDirectory(prefix="hl115_ch_negline_") as td:
        tmp = Path(td)
        _, cargo_home = prepare_vendor_pool(tmp, include_const_hex_120=False)
        deps = build_workspace(
            HARNESS / "Cargo.toml",
            tmp / "target",
            cargo_home,
            locked=True,
            extra_args=["-p", "frame_probe", "--features", "neg_line_stub"],
        )
        graded = {int(r["start"], 16): r for r in grade_deps(deps, target, library, [0x38DC850])}
        if 0x38DC850 not in graded:
            results["neg_line_stub"] = "REJECTED (0x38dc850=window_absent)"
        else:
            fld = next(f for f in graded[0x38DC850]["fields"] if f["offset"] == 0x29B)
            require(
                fld["class"] == "other",
                f"neg_line_stub 0x38dc850+0x29b: expected other, got {fld['class']}",
            )
            results["neg_line_stub"] = f"REJECTED (0x38dc850+0x29b=other({fld['compiled'].get('size')}B))"

    return results


def run_mutation_controls(payload: dict, bodies: bytes, target: refs.Target) -> dict[str, str]:
    results: dict[str, str] = {}

    def expect_reject(name: str, p: dict, b: bytes) -> None:
        try:
            verify_records_against_target(p, b, target)
        except (RuntimeError, ValueError, AssertionError, KeyError) as exc:
            results[name] = f"REJECTED ({exc})"
            return
        raise RuntimeError(f"mutation control unexpectedly passed: {name}")

    # 1. Non-reloc byte flip in bodies.bin
    bad_b = bytearray(bodies)
    bad_b[0] ^= 0x01
    expect_reject("byte_flip", payload, bytes(bad_b))

    # 2. Dropped relocation field
    bad_p = copy.deepcopy(payload)
    bad_p["windows"][0]["fields"].pop(0)
    expect_reject("reloc_drop", bad_p, bodies)

    # 3. Forged class on the one remaining diff (0x3916360+0x9e other -> code)
    bad_p = copy.deepcopy(payload)
    rec_3916 = next(w for w in bad_p["windows"] if w["start"] == 0x3916360)
    fld_9e = next(f for f in rec_3916["fields"] if f["offset"] == 0x9E)
    fld_9e["class"] = "code"
    expect_reject("class_forgery", bad_p, bodies)

    # 4. Destination address shift (+16)
    bad_p = copy.deepcopy(payload)
    fld0 = next(f for f in bad_p["windows"][0]["fields"] if f["class"] == "code")
    fld0["to"] = hex(int(fld0["to"], 16) + 16)
    expect_reject("dest_shift", bad_p, bodies)

    return results


def write_manifest() -> None:
    tracked = [
        "README.md",
        "verify.py",
        "records.json",
        "bodies.bin",
        "offline.log",
        "harness/Cargo.toml",
        "harness/Cargo.lock",
        "harness/base/Cargo.toml",
        "harness/base/src/lib.rs",
        "harness/base/src/metrics.rs",
        "harness/base/src/records.rs",
        "harness/frame_probe/Cargo.toml",
        "harness/frame_probe/src/main.rs",
        "harness/code_probe/Cargo.toml",
        "harness/code_probe/src/main.rs",
    ]
    lines = []
    for rel in sorted(tracked):
        p = HERE / rel
        if p.is_file():
            lines.append(f"{sha256_file(p)}  {rel}")
    (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--lock", action="store_true")
    args = ap.parse_args()

    if args.lock:
        with tempfile.TemporaryDirectory(prefix="hl115_ch_lock_") as td:
            tmp = Path(td)
            _, cargo_home = prepare_vendor_pool(tmp, include_const_hex_120=False)
            env = os.environ.copy()
            env["CARGO_HOME"] = str(cargo_home)
            subprocess.run(
                cargo_cmd()
                + [
                    "generate-lockfile",
                    "--offline",
                    "--manifest-path",
                    str(HARNESS / "Cargo.toml"),
                ],
                env=env,
                check=True,
            )
            print("Generated harness/Cargo.lock offline.")
            return 0

    if not args.generate and not args.check:
        args.check = True

    node_path = ROOT / NODE_REL
    require(node_path.is_file(), f"missing target binary: {NODE_REL}")
    require(sha256_file(node_path) == TARGET_SHA256, "target binary sha256 mismatch")

    target = refs.Target()
    library = placer.library()

    with tempfile.TemporaryDirectory(prefix="hl115_ch_build1_") as td:
        tmp = Path(td)
        _, cargo_home = prepare_vendor_pool(tmp, include_const_hex_120=False)
        deps = build_workspace(HARNESS / "Cargo.toml", tmp / "target", cargo_home, locked=True)
        graded = grade_deps(deps, target, library, WANTED_STARTS)
        payload, bodies = assemble_records_and_bodies(graded, target)
        verify_records_against_target(payload, bodies, target)
        run_rust_unit_tests(HARNESS / "Cargo.toml", tmp / "target", cargo_home)

    if args.generate:
        (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(bodies)
        write_manifest()
        print(
            f"GENERATED {payload['summary']['windows']} windows "
            f"({payload['summary']['bytes']} B): "
            f"{payload['summary']['equal_refs']}/{payload['summary']['non_cell_refs']} non-cell equal "
            f"(+{payload['summary']['cell_refs']} cell), "
            f"{payload['summary']['full_non_cell_windows']}/{payload['summary']['windows']} at 100%, "
            f"bodies_sha256={payload['bodies_sha256']}"
        )
        return 0

    # --check: compare fresh build against committed records.json and bodies.bin
    rec_path = HERE / "records.json"
    body_path = HERE / "bodies.bin"
    require(rec_path.is_file() and body_path.is_file(), "missing records.json or bodies.bin")
    committed_payload = json.loads(rec_path.read_text(encoding="utf-8"))
    committed_bodies = body_path.read_bytes()
    require(bodies == committed_bodies, "fresh build bodies.bin differs from committed bodies.bin")
    require(
        payload == committed_payload,
        "fresh build records.json differs from committed records.json",
    )

    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="hl115_ch_build2_") as td2:
            tmp2 = Path(td2)
            _, cargo_home2 = prepare_vendor_pool(tmp2, include_const_hex_120=False)
            deps2 = build_workspace(HARNESS / "Cargo.toml", tmp2 / "target", cargo_home2, locked=True)
            graded2 = grade_deps(deps2, target, library, WANTED_STARTS)
            payload2, bodies2 = assemble_records_and_bodies(graded2, target)
            require(bodies2 == bodies, "double-build bodies.bin non-deterministic")
            require(payload2 == payload, "double-build records.json non-deterministic")

    src_controls = run_compiled_negative_controls(target, library)
    mut_controls = run_mutation_controls(payload, bodies, target)

    print(
        f"CHECK OK: {payload['summary']['windows']} windows "
        f"({payload['summary']['bytes']} B): "
        f"{payload['summary']['equal_refs']}/{payload['summary']['non_cell_refs']} non-cell equal "
        f"(+{payload['summary']['cell_refs']} cell), "
        f"{payload['summary']['full_non_cell_windows']}/{payload['summary']['windows']} at 100%, "
        f"bodies_sha256={payload['bodies_sha256']}"
    )
    for k, v in sorted(src_controls.items()):
        print(f"  compiled_control[{k}]: {v}")
    for k, v in sorted(mut_controls.items()):
        print(f"  mutation_control[{k}]: {v}")
    if args.double_build:
        print("  double_build: BIT-IDENTICAL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
