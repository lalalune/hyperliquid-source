#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #3927: Rebuild and verify three uncovered profiled-mutex FDEs on node #115.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Windows (+1,589 B net-new .text, 0 non-reloc diffs, 0 overlaps):
  1. node115-fp-i3927-profiled-mutex-batch-remove-4fbc3c0  (0x4fbc3c0..0x4fbc591, 465 B, node-runtime)
  2. node115-fp-i3927-profiled-mutex-arc-replace-4fbc5a0   (0x4fbc5a0..0x4fbc7d2, 562 B, node-runtime)
  3. node115-fp-i3922-profiled-mutex-arc-replace-2a35190   (0x2a35190..0x2a353c2, 562 B, evm-rpc)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CASES = (
    {
        "id": "node115-fp-i3927-profiled-mutex-batch-remove-4fbc3c0",
        "component": "node-runtime",
        "symbol_key": "target_4fbc3c0",
        "start": 0x4FBC3C0,
        "end": 0x4FBC591,
        "label": "ProfiledMutex<FxHashMap<Key40, u64>> batch remove and saturating max update (0x4fbc3c0)",
    },
    {
        "id": "node115-fp-i3927-profiled-mutex-arc-replace-4fbc5a0",
        "component": "node-runtime",
        "symbol_key": "target_4fbc5a0",
        "start": 0x4FBC5A0,
        "end": 0x4FBC7D2,
        "label": "ProfiledMutex<Arc<T>>::replace swapping guarded Arc and returning old value (0x4fbc5a0)",
    },
    {
        "id": "node115-fp-i3922-profiled-mutex-arc-replace-2a35190",
        "component": "evm-rpc",
        "symbol_key": "target_2a35190",
        "start": 0x2A35190,
        "end": 0x2A353C2,
        "label": "ProfiledMutex<Arc<T>>::replace swapping guarded Arc and returning old value (0x2a35190)",
    },
)

ALLOWED_RELOC_KINDS = {2, 4, 9, 41, 42}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf(blob: bytes):
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", blob, off)
        secs.append(sh)
    shstr_off = secs[e_shstrndx][4]

    def get_str(tbl: int, idx: int) -> str:
        end = blob.index(b"\x00", tbl + idx)
        return blob[tbl + idx : end].decode("utf-8", "replace")

    named = {get_str(shstr_off, s[0]): (i, s) for i, s in enumerate(secs)}
    return secs, named, get_str


def load_target_text() -> tuple[int, bytes]:
    target_path = ROOT / TARGET_REL
    blob = target_path.read_bytes()
    require(len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256, "target node #115 digest/size mismatch")
    _, named, _ = parse_elf(blob)
    _, text_sec = named[".text"]
    return text_sec[3], blob[text_sec[4] : text_sec[4] + text_sec[5]]


def find_rustc_195() -> list[str]:
    for cand in (["cargo", "+1.95.0"], ["cargo"]):
        proc = subprocess.run([*cand, "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and "1.95.0" in proc.stdout:
            return cand
    raise RuntimeError("cargo/rustc 1.95.0 not found")


def clean_env(cargo_home: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def build_and_extract(harness_dir: pathlib.Path, lock_mode: bool = True) -> dict[str, dict]:
    cargo = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="pmw1-build-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "rustc",
            "--release",
            "--offline",
            *(["--locked"] if lock_mode else []),
            "--manifest-path",
            str(harness_dir / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
            "--",
            "-Csave-temps",
            "-Csymbol-mangling-version=v0",
            "-Clinker=true",
        ]
        proc = subprocess.run(cmd, cwd=ROOT, env=clean_env(cargo_home), capture_output=True, text=True, check=False)
        require(proc.returncode == 0, f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

        found: dict[str, dict] = {}
        objs = sorted(glob.glob(str(target_dir / "release/deps/profiled_mutex_wave1*.rcgu.o")))
        require(len(objs) > 0, "no compiled .rcgu.o objects produced")
        for obj in objs:
            blob = pathlib.Path(obj).read_bytes()
            secs, named, get_str = parse_elf(blob)
            if ".symtab" not in named:
                continue
            _, symsec = named[".symtab"]
            str_off = secs[symsec[6]][4]
            syms = []
            for pos in range(symsec[4], symsec[4] + symsec[5], symsec[9]):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", blob, pos)
                syms.append((get_str(str_off, st_name), st_info & 0xF, st_shndx, st_value, st_size))
            rela_by_target = {s[7]: s for s in secs if s[1] == 4}
            for name, st_type, st_shndx, st_value, st_size in syms:
                if st_type != 2 or st_size == 0 or st_shndx >= len(secs):
                    continue
                for case in CASES:
                    key = case["symbol_key"]
                    if key in name and f"{len(key)}{key}" in name:
                        sec = secs[st_shndx]
                        body = blob[sec[4] + st_value : sec[4] + st_value + st_size]
                        relocs = []
                        if st_shndx in rela_by_target:
                            rsec = rela_by_target[st_shndx]
                            for rpos in range(rsec[4], rsec[4] + rsec[5], rsec[9]):
                                r_off, r_info, r_addend = struct.unpack_from("<QQq", blob, rpos)
                                if st_value <= r_off < st_value + st_size:
                                    kind = r_info & 0xFFFFFFFF
                                    sym_idx = r_info >> 32
                                    sym_name = syms[sym_idx][0] if sym_idx < len(syms) else ""
                                    require(kind in ALLOWED_RELOC_KINDS, f"unexpected reloc kind {kind} in {key}")
                                    relocs.append(
                                        {
                                            "offset": int(r_off - st_value),
                                            "width": 4,
                                            "kind": int(kind),
                                            "addend": int(r_addend),
                                            "symbol": sym_name,
                                        }
                                    )
                        relocs.sort(key=lambda r: r["offset"])
                        require(key not in found, f"duplicate symbol match for {key}")
                        found[key] = {"symbol": name, "body": body, "relocations": relocs}
        for case in CASES:
            require(case["symbol_key"] in found, f"missing compiled function {case['symbol_key']}")
        return found


def run_rust_tests() -> str:
    cargo = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="pmw1-test-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HERE / "harness/Cargo.toml"),
            "--target-dir",
            str(target_dir),
        ]
        proc = subprocess.run(cmd, cwd=ROOT, env=clean_env(cargo_home), capture_output=True, text=True, check=False)
        require(proc.returncode == 0, f"cargo test failed:\n{proc.stdout}\n{proc.stderr}")
        require("3 passed; 0 failed" in proc.stdout, f"unexpected cargo test output:\n{proc.stdout}")
        return "3 passed; 0 failed"


def compare_records(extracted: dict[str, dict], text_va: int, text: bytes) -> tuple[bytes, dict]:
    bodies = bytearray()
    records = []
    for case in CASES:
        va = case["start"]
        end = case["end"]
        want_len = end - va
        tbody = text[va - text_va : end - text_va]
        item = extracted[case["symbol_key"]]
        body = item["body"]
        relocs = item["relocations"]
        require(len(body) == want_len, f"{case['id']}: length {len(body)} != {want_len}")
        cmp = byte_progress.compare(body, tbody, relocs)
        require(
            cmp["relocation_qualified"] and len(cmp["non_relocation_difference_offsets"]) == 0,
            f"{case['id']}: non-reloc diffs {cmp['non_relocation_difference_offsets'][:10]}",
        )
        src_off = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": case["id"],
                "component": case["component"],
                "label": case["label"],
                "target": "node115",
                "start": va,
                "end": end,
                "target_start": hex(va),
                "target_end": hex(end),
                "bytes": want_len,
                "source_offset": src_off,
                "symbol": item["symbol"],
                "body_sha256": sha256_bytes(body),
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tbody),
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "non_reloc_diff_bytes": len(cmp["non_relocation_difference_offsets"]),
                "relocation_qualified": cmp["relocation_qualified"],
                "relocations": relocs,
            }
        )
    bodies_bytes = bytes(bodies)
    doc = {
        "schema_version": 1,
        "target_rel": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "bodies_bytes": len(bodies_bytes),
        "total_windows": len(records),
        "total_bytes": sum(r["bytes"] for r in records),
        "total_raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "total_relocations": sum(len(r["relocations"]) for r in records),
        "records": records,
    }
    return bodies_bytes, doc


def run_binary_negative_controls(bodies: bytes, doc: dict, text_va: int, text: bytes) -> int:
    rejected = 0
    for rec in doc["records"]:
        va, end = rec["start"], rec["end"]
        tbody = text[va - text_va : end - text_va]
        body = bodies[rec["source_offset"] : rec["source_offset"] + rec["bytes"]]
        rel_set = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + r["width"])}
        non_rel = [i for i in range(len(body)) if i not in rel_set]
        for idx in (non_rel[0], non_rel[len(non_rel) // 2]):
            mut = bytearray(body)
            mut[idx] ^= 0xFF
            res = byte_progress.compare(bytes(mut), tbody, rec["relocations"])
            require(not res["relocation_qualified"], f"binary mutation at {rec['id']}+{idx} was not rejected")
            rejected += 1
    return rejected


def run_source_negative_controls(text_va: int, text: bytes) -> int:
    rejected = 0
    mutations = (
        ("sample_flag_neq_zero", "if self.sample == 1 {", "if self.sample != 0 {"),
        ("sample_divisor_49", "NonZeroUsize::new(50)", "NonZeroUsize::new(49)"),
    )
    for label, old, new in mutations:
        with tempfile.TemporaryDirectory(prefix=f"pmw1-neg-{label}-") as td:
            hcopy = pathlib.Path(td) / "harness"
            shutil.copytree(HERE / "harness", hcopy)
            # Rewrite relative vendor paths so temp copy still resolves repo-vendored crates offline.
            vendor_abs = str(ROOT / "src")
            toml = (hcopy / "Cargo.toml").read_text(encoding="utf-8")
            (hcopy / "Cargo.toml").write_text(toml.replace("../../../../src", vendor_abs), encoding="utf-8")
            src_path = hcopy / "src/main.rs"
            src = src_path.read_text(encoding="utf-8")
            require(old in src, f"source negative control {label}: missing pattern {old!r}")
            src_path.write_text(src.replace(old, new, 1), encoding="utf-8")
            ext = build_and_extract(hcopy, lock_mode=False)
            failed = False
            try:
                compare_records(ext, text_va, text)
            except RuntimeError:
                failed = True
            require(failed, f"source negative control {label} was not rejected")
            rejected += 1
    return rejected


def write_manifest() -> None:
    files = sorted(
        [
            "README.md",
            "verify.py",
            "bodies.bin",
            "records.json",
            "offline.log",
            "harness/Cargo.toml",
            "harness/Cargo.lock",
            "harness/src/main.rs",
            "harness/sampler/Cargo.toml",
            "harness/sampler/src/lib.rs",
        ]
    )
    out = []
    for rel in files:
        p = HERE / rel
        require(p.is_file(), f"missing manifest file: {rel}")
        out.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(out), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin, records.json, offline.log, MANIFEST.sha256")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild from source and verify against committed artifacts")
    ap.add_argument("--check", action="store_true", help="Verify committed bodies.bin and records.json against node #115 without rebuilding")
    ap.add_argument("--double-build", action="store_true", help="Run deterministic double-build and source negative controls")
    args = ap.parse_args()

    text_va, text = load_target_text()
    log_lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]

    if args.write:
        ext1 = build_and_extract(HERE / "harness")
        bodies1, doc1 = compare_records(ext1, text_va, text)
        ext2 = build_and_extract(HERE / "harness")
        bodies2, _ = compare_records(ext2, text_va, text)
        require(bodies1 == bodies2, "non-deterministic double build")
        rust_summary = run_rust_tests()
        bin_neg = run_binary_negative_controls(bodies1, doc1, text_va, text)
        src_neg = run_source_negative_controls(text_va, text)

        (HERE / "bodies.bin").write_bytes(bodies1)
        (HERE / "records.json").write_text(json.dumps(doc1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        log_lines.append(f"bodies_sha256: {doc1['bodies_sha256']} ({doc1['bodies_bytes']} B)")
        for rec in doc1["records"]:
            log_lines.append(
                f"window {rec['id']}: {rec['target_start']}..{rec['target_end']} "
                f"({rec['bytes']} B, raw_equal={rec['raw_equal_bytes']}, relocs={len(rec['relocations'])}, "
                f"non_reloc_diffs={rec['non_reloc_diff_bytes']}, rq={rec['relocation_qualified']})"
            )
        log_lines.append("double_build: deterministic bit-identical bodies.bin")
        log_lines.append(f"rust_unit_tests: {rust_summary}")
        log_lines.append(f"binary_negative_controls: {bin_neg}/{bin_neg} rejected")
        log_lines.append(f"source_negative_controls: {src_neg}/{src_neg} rejected")
        (HERE / "offline.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        write_manifest()
        sys.stdout.write("\n".join(log_lines) + "\n")
        return 0

    committed_bodies = (HERE / "bodies.bin").read_bytes()
    committed_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    require(sha256_bytes(committed_bodies) == committed_doc["bodies_sha256"], "bodies.bin sha256 mismatch")

    for rec in committed_doc["records"]:
        va, end = rec["start"], rec["end"]
        tbody = text[va - text_va : end - text_va]
        body = committed_bodies[rec["source_offset"] : rec["source_offset"] + rec["bytes"]]
        require(sha256_bytes(body) == rec["body_sha256"], f"body_sha256 mismatch for {rec['id']}")
        require(sha256_bytes(tbody) == rec["target_body_sha256"], f"target_body_sha256 mismatch for {rec['id']}")
        res = byte_progress.compare(body, tbody, rec["relocations"])
        require(
            res["relocation_qualified"] and len(res["non_relocation_difference_offsets"]) == 0,
            f"compare failed for {rec['id']}",
        )
        require(res["raw_equal_bytes"] == rec["raw_equal_bytes"], f"raw_equal_bytes drift for {rec['id']}")

    bin_neg = run_binary_negative_controls(committed_bodies, committed_doc, text_va, text)
    log_lines.append(f"committed_check: {len(committed_doc['records'])}/3 windows relocation_qualified=True, 0 non-reloc diffs")
    log_lines.append(f"binary_negative_controls: {bin_neg}/{bin_neg} rejected")

    if args.rebuild or args.double_build:
        ext1 = build_and_extract(HERE / "harness")
        bodies1, _ = compare_records(ext1, text_va, text)
        require(bodies1 == committed_bodies, "rebuilt bodies.bin differs from committed bodies.bin")
        log_lines.append("rebuild: bit-identical to committed bodies.bin")
        rust_summary = run_rust_tests()
        log_lines.append(f"rust_unit_tests: {rust_summary}")
    if args.double_build:
        ext2 = build_and_extract(HERE / "harness")
        bodies2, _ = compare_records(ext2, text_va, text)
        require(bodies2 == committed_bodies, "second build differs from committed bodies.bin")
        src_neg = run_source_negative_controls(text_va, text)
        log_lines.append("double_build: deterministic bit-identical bodies.bin")
        log_lines.append(f"source_negative_controls: {src_neg}/{src_neg} rejected")

    sys.stdout.write("\n".join(log_lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
