#!/usr/bin/env python3
"""Deterministic clean-room rebuild & ELF-relocation verifier for #3924 Wave 2.

Target Node #115 FDE (789 B total, 0 overlaps):
  - 0x420e150..0x420e465 (789 B): OutcomeTracker::find_active_venue
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"

NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXT_FLAGS = [
    "--edition=2021",
    "--crate-type=rlib",
    "--crate-name=ext_types",
    "-Copt-level=3",
    "-Ctarget-cpu=x86-64",
]

RUSTC_FLAGS = [
    "--edition=2021",
    "-Copt-level=3",
    "-Ctarget-cpu=x86-64",
    "-Ccodegen-units=16",
]

TARGET = {
    "id": "node115-i3924-outcome-find-active-venue-420e150",
    "sym_substr": "17find_active_venue",
    "start": 0x420E150,
    "end": 0x420E465,
    "label": "action-dispatch OutcomeTracker::find_active_venue (0x420e150, 789 B)",
    "reloc_targets": {
        0x178: 0x64DF9F8,
        0x1AE: 0x07C8ACC,
        0x1D6: 0x42320D0,
        0x1E2: 0x64DF9F8,
        0x246: 0x37C4200,
        0x280: 0x07C8ACC,
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_node115() -> Path | None:
    env_p = os.environ.get("HL_NODE_115")
    candidates = []
    if env_p:
        candidates.append(Path(env_p))
    candidates.extend(
        [
            ROOT / "artifacts" / "node" / "115" / "hl-node",
            Path("/srv/lfs-cache/hl-node-115"),
        ]
    )
    for p in candidates:
        if p.is_file() and p.stat().st_size > 1_000_000:
            if sha256_file(p) == NODE115_SHA256:
                return p
    return None


def find_rustc() -> str:
    for cand in (
        os.environ.get("RUSTC"),
        shutil.which("rustc"),
    ):
        if cand and os.path.isfile(cand):
            return cand
    raise FileNotFoundError("rustc 1.95.0 not found")


def v2o(elf: bytes, va: int) -> int:
    e_phoff, = struct.unpack_from("<Q", elf, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    for i in range(e_phnum):
        p_type, _, p_off, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", elf, e_phoff + i * e_phentsize
        )
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_off + (va - p_vaddr)
    raise ValueError(f"VA {va:#x} not mapped in PT_LOAD")


def verify_fde_bounds(node_path: Path, start: int, end: int) -> None:
    out = subprocess.check_output(
        ["readelf", "--debug-dump=frames-interp", str(node_path)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    needle = f"pc={start:016x}..{end:016x}"
    if needle not in out:
        raise AssertionError(f"Exact .eh_frame FDE {needle} not found in Node #115")


def parse_obj_symbol(obj_path: Path, sym_substr: str) -> dict | None:
    raw = obj_path.read_bytes()
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = raw[secs[e_shstrndx][4] : secs[e_shstrndx][4] + secs[e_shstrndx][5]]

    def gstr(buf: bytes, off: int) -> str:
        return buf[off : buf.index(b"\x00", off)].decode("utf-8", "replace")

    named = {i: (gstr(shstr, sh[0]), sh) for i, sh in enumerate(secs)}
    sym_sec = next((sh for n, sh in named.values() if n == ".symtab"), None)
    str_sec = next((sh for n, sh in named.values() if n == ".strtab"), None)
    if sym_sec is None or str_sec is None:
        return None
    strbuf = raw[str_sec[4] : str_sec[4] + str_sec[5]]
    syms = []
    for off in range(0, sym_sec[5], sym_sec[9]):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", raw, sym_sec[4] + off
        )
        syms.append((gstr(strbuf, st_name), st_shndx, st_value, st_size))

    for name, shndx, val, sz in syms:
        if sym_substr in name and sz > 0 and "closure" not in name:
            sec_name, sec = named[shndx]
            body = raw[sec[4] + val : sec[4] + val + sz]
            rela = next(
                (sh for n, sh in named.values() if n == ".rela" + sec_name), None
            )
            relocs = []
            if rela is not None:
                for roff in range(0, rela[5], rela[9]):
                    r_offset, r_info, r_addend = struct.unpack_from(
                        "<QQq", raw, rela[4] + roff
                    )
                    rel_off = r_offset - val
                    if 0 <= rel_off < sz:
                        rsym = syms[r_info >> 32][0]
                        relocs.append(
                            {
                                "offset": rel_off,
                                "width": 4,
                                "kind": int(r_info & 0xFFFFFFFF),
                                "symbol": rsym,
                                "addend": int(r_addend),
                            }
                        )
            relocs.sort(key=lambda r: r["offset"])
            return {"symbol": name, "body": body, "relocations": relocs}
    return None


def build_one(rustc: str, src_path: Path, ext_path: Path, workdir: Path) -> dict:
    ext_dir = workdir / "ext"
    obj_dir = workdir / "obj"
    ext_dir.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        [rustc, *EXT_FLAGS, "--out-dir", str(ext_dir), str(ext_path)]
    )
    subprocess.check_call(
        [
            rustc,
            *RUSTC_FLAGS,
            "--emit=obj",
            "--out-dir",
            str(obj_dir),
            "--extern",
            f"ext_types={ext_dir / 'libext_types.rlib'}",
            "-L",
            str(ext_dir),
            str(src_path),
        ]
    )
    for obj in sorted(glob.glob(str(obj_dir / "*.o"))):
        res = parse_obj_symbol(Path(obj), TARGET["sym_substr"])
        if res is not None:
            return res
    raise RuntimeError(f"Symbol {TARGET['sym_substr']} not found in {obj_dir}")


def compare_body(built: bytes, tgt: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    if len(built) != len(tgt):
        return 0, abs(len(built) - len(tgt)) + min(len(built), len(tgt)), []
    mask = bytearray(len(built))
    for r in relocs:
        for i in range(r["width"]):
            if r["offset"] + i < len(mask):
                mask[r["offset"] + i] = 1
    raw_eq = sum(1 for a, b in zip(built, tgt) if a == b)
    diffs = [i for i in range(len(built)) if built[i] != tgt[i] and not mask[i]]
    return raw_eq, len(diffs), diffs


def run_rust_unit_tests(rustc: str, workdir: Path) -> list[str]:
    ext_dir = workdir / "test_ext"
    ext_dir.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        [
            rustc,
            *EXT_FLAGS,
            "--out-dir",
            str(ext_dir),
            str(HARNESS_DIR / "ext_types.rs"),
        ]
    )
    test_bin = workdir / "find_active_venue_tests"
    subprocess.check_call(
        [
            rustc,
            "--edition=2021",
            "--test",
            "-Copt-level=3",
            "--extern",
            f"ext_types={ext_dir / 'libext_types.rlib'}",
            "-L",
            str(ext_dir),
            "-o",
            str(test_bin),
            str(HARNESS_DIR / "find_active_venue.rs"),
        ]
    )
    out = subprocess.check_output([str(test_bin), "--nocapture"], text=True)
    return [line.strip() for line in out.splitlines() if line.strip().startswith(("test ", "test result:"))]


def run_negative_controls(rustc: str, tgt_body: bytes) -> list[dict]:
    orig_src = (HARNESS_DIR / "find_active_venue.rs").read_text(encoding="utf-8")
    ext_src = HARNESS_DIR / "ext_types.rs"
    controls = [
        (
            "status_pending_instead_of_active",
            orig_src.replace("VenueStatus::Active", "VenueStatus::Pending"),
        ),
        (
            "wrong_error_string_len",
            orig_src.replace('"invalid venue"', '"invalid venue!"'),
        ),
        (
            "wrong_map_offset_148",
            orig_src.replace("pub pad: [u8; 0x140],", "pub pad: [u8; 0x148],"),
        ),
        (
            "ok_or_else_instead_of_ok_or",
            orig_src.replace(
                '.ok_or(L1Error::CustomStr("invalid venue"))',
                '.ok_or_else(|| L1Error::CustomStr("invalid venue"))',
            ),
        ),
    ]
    results = []
    for name, mutated in controls:
        assert mutated != orig_src, f"Negative control {name} did not mutate source"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            msrc = td_p / "find_active_venue.rs"
            msrc.write_text(mutated, encoding="utf-8")
            built = build_one(rustc, msrc, ext_src, td_p)
            _, non_reloc_diffs, _ = compare_body(built["body"], tgt_body, built["relocations"])
            size_diff = len(built["body"]) != len(tgt_body)
            rejected = size_diff or non_reloc_diffs > 0
            if not rejected:
                raise AssertionError(f"Negative control {name} unexpectedly matched target!")
            results.append(
                {
                    "name": name,
                    "built_length": len(built["body"]),
                    "non_reloc_diffs": non_reloc_diffs,
                    "rejected": True,
                }
            )
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    node_path = find_node115()
    if node_path is None:
        raise FileNotFoundError("Node #115 binary not found")
    rustc = find_rustc()
    rustc_ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    if "1.95.0" not in rustc_ver:
        raise RuntimeError(f"Expected rustc 1.95.0, got {rustc_ver}")

    elf = node_path.read_bytes()
    start, end = TARGET["start"], TARGET["end"]
    length = end - start
    verify_fde_bounds(node_path, start, end)
    tgt_body = elf[v2o(elf, start) : v2o(elf, start) + length]

    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        b1 = build_one(
            rustc,
            HARNESS_DIR / "find_active_venue.rs",
            HARNESS_DIR / "ext_types.rs",
            Path(td1),
        )
        b2 = build_one(
            rustc,
            HARNESS_DIR / "find_active_venue.rs",
            HARNESS_DIR / "ext_types.rs",
            Path(td2),
        )
        unit_test_lines = run_rust_unit_tests(rustc, Path(td1))

    if (b1["symbol"], sha256_bytes(b1["body"]), b1["relocations"]) != (
        b2["symbol"],
        sha256_bytes(b2["body"]),
        b2["relocations"],
    ):
        raise AssertionError("Non-deterministic double-build")

    built_body = b1["body"]
    relocs = []
    for r in b1["relocations"]:
        off = r["offset"]
        if off not in TARGET["reloc_targets"]:
            raise AssertionError(f"Unexpected relocation offset {off:#x}")
        relocs.append(
            {
                "offset": off,
                "width": 4,
                "kind": r["kind"],
                "symbol": r["symbol"],
                "addend": r["addend"],
                "node_target": TARGET["reloc_targets"][off],
            }
        )
    if len(relocs) != len(TARGET["reloc_targets"]):
        raise AssertionError(
            f"Relocation count mismatch: {len(relocs)} vs {len(TARGET['reloc_targets'])}"
        )

    raw_eq, non_reloc_diffs, diff_offs = compare_body(built_body, tgt_body, relocs)
    if non_reloc_diffs != 0:
        raise AssertionError(
            f"{TARGET['id']} failed: len={len(built_body)}/{length} non_reloc_diffs={non_reloc_diffs} first={diff_offs[:10]}"
        )

    neg_controls = run_negative_controls(rustc, tgt_body)

    rec = {
        "id": TARGET["id"],
        "label": TARGET["label"],
        "component": "action-dispatch",
        "dependency": "first-party",
        "source_kind": "clean-room rebuild",
        "start": start,
        "end": end,
        "target_body_sha256": sha256_bytes(tgt_body),
        "source_body_sha256": sha256_bytes(built_body),
        "source_offset": 0,
        "source_length": len(built_body),
        "raw_equal_bytes": raw_eq,
        "non_relocation_diffs": 0,
        "harness_symbol": b1["symbol"],
        "relocations": relocs,
    }

    log_lines = [
        f"rustc: {rustc_ver}",
        f"target_sha256: {NODE115_SHA256}",
        f"flags: {' '.join(RUSTC_FLAGS)}",
        "deterministic_double_build: PASS",
        f"PASS {TARGET['id']}: {start:#x}..{end:#x} ({length} B), raw_eq={raw_eq}/{length}, relocs={len(relocs)}, non_reloc_diffs=0",
    ]
    for nc in neg_controls:
        log_lines.append(
            f"NEG_CONTROL PASS {nc['name']}: built_len={nc['built_length']} non_reloc_diffs={nc['non_reloc_diffs']}"
        )
    for ut in unit_test_lines:
        log_lines.append(f"RUST_TEST {ut}")

    payload = {
        "target_sha256": NODE115_SHA256,
        "rustc": rustc_ver,
        "flags": RUSTC_FLAGS,
        "total_bytes": len(built_body),
        "total_raw_equal_bytes": raw_eq,
        "total_relocations": len(relocs),
        "deterministic_double_build": True,
        "negative_controls": neg_controls,
        "rust_unit_tests": unit_test_lines,
        "records": [rec],
    }

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(built_body)
        (PACKET_DIR / "records.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        (PACKET_DIR / "offline.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        manifest_files = [
            "README.md",
            "bodies.bin",
            "harness/ext_types.rs",
            "harness/find_active_venue.rs",
            "offline.log",
            "records.json",
            "verify.py",
        ]
        manifest_lines = [
            f"{sha256_file(PACKET_DIR / rel)}  {rel}" for rel in sorted(manifest_files)
        ]
        (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    print("\n".join(log_lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
