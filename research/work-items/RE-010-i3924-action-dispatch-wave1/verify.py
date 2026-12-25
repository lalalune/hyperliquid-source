#!/usr/bin/env python3
"""Deterministic clean-room rebuild & ELF-relocation verifier for #3924 Wave 1.

Targets 6 uncovered Linux x86-64 Node #115 FDEs (3,784 B total):
  - 0x2befe20..0x2bf00e8 (712 B): Exchange<NoopAux>::set_rate
  - 0x54cc950..0x54ccc18 (712 B): Exchange<LiveAux>::set_rate
  - 0x54ccc20..0x54ccee8 (712 B): Exchange<SimAux>::set_rate
  - 0x469dfb0..0x469e162 (434 B): has_role (L1Map<RoleKey, BTreeSet<Addr>>::get)
  - 0x51a5e50..0x51a60af (607 B): check_users<NoopAux>
  - 0x51a60b0..0x51a630f (607 B): check_users<LiveAux>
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
JEM_ABI_RS = (
    ROOT
    / "research"
    / "work-items"
    / "RE-002-i3929-sysroot-btree-fromiter-census"
    / "harness"
    / "jem_abi.rs"
)

NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

RUSTC_FLAGS = [
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Crelocation-model=pie",
    "-Ccodegen-units=16",
]

TARGETS = [
    {
        "id": "node115-i3924-exchange-set-rate-noop-2befe20",
        "crate": "set_rate",
        "sym_substr": "8set_rate",
        "variant": "noop",
        "start": 0x2BEFE20,
        "end": 0x2BF00E8,
        "label": "action-dispatch Exchange<NoopAux>::set_rate (0x2befe20, 712 B)",
        "reloc_targets": {
            0x05D: 0x35BD700,
            0x0AF: 0x64E4E60,
            0x0F2: 0x64E4E68,
            0x119: 0x42320D0,
            0x13A: 0x64E79A8,
            0x160: 0x4557AD0,
            0x280: 0x64DF4A0,
            0x2BC: 0x64DF4A0,
            0x2C4: 0x63F0A50,
        },
    },
    {
        "id": "node115-i3924-exchange-set-rate-live-54cc950",
        "crate": "set_rate",
        "sym_substr": "8set_rate",
        "variant": "live",
        "start": 0x54CC950,
        "end": 0x54CCC18,
        "label": "action-dispatch Exchange<LiveAux>::set_rate (0x54cc950, 712 B)",
        "reloc_targets": {
            0x05D: 0x35BD700,
            0x0AF: 0x64E4E60,
            0x0F2: 0x64E4E68,
            0x119: 0x42320D0,
            0x13A: 0x64E79A8,
            0x160: 0x4557AD0,
            0x280: 0x64DF4A0,
            0x2BC: 0x64DF4A0,
            0x2C4: 0x63F0A50,
        },
    },
    {
        "id": "node115-i3924-exchange-set-rate-sim-54ccc20",
        "crate": "set_rate",
        "sym_substr": "8set_rate",
        "variant": "sim",
        "start": 0x54CCC20,
        "end": 0x54CCEE8,
        "label": "action-dispatch Exchange<SimAux>::set_rate (0x54ccc20, 712 B)",
        "reloc_targets": {
            0x05D: 0x35BD700,
            0x0AF: 0x64E4E60,
            0x0F2: 0x64E4E68,
            0x119: 0x42320D0,
            0x13A: 0x64E79A8,
            0x160: 0x4557AD0,
            0x280: 0x64DF4A0,
            0x2BC: 0x64DF4A0,
            0x2C4: 0x63F0A50,
        },
    },
    {
        "id": "node115-i3924-role-map-has-role-469dfb0",
        "crate": "has_role",
        "sym_substr": "8has_role",
        "variant": "only",
        "start": 0x469DFB0,
        "end": 0x469E162,
        "label": "action-dispatch L1Map<RoleKey, BTreeSet<Addr>>::has_role (0x469dfb0, 434 B)",
        "reloc_targets": {
            0x0C0: 0x4558FE0,
            0x109: 0x64DFB50,
        },
    },
    {
        "id": "node115-i3924-exchange-check-users-noop-51a5e50",
        "crate": "check_users",
        "sym_substr": "11check_users",
        "variant": "noop",
        "start": 0x51A5E50,
        "end": 0x51A60AF,
        "label": "action-dispatch check_users<NoopAux> (0x51a5e50, 607 B)",
        "reloc_targets": {
            0x073: 0x64DFB50,
            0x183: 0x64DFB50,
            0x1E1: 0x57F8FF0,
            0x21C: 0x55FF2F0,
        },
    },
    {
        "id": "node115-i3924-exchange-check-users-live-51a60b0",
        "crate": "check_users",
        "sym_substr": "11check_users",
        "variant": "live",
        "start": 0x51A60B0,
        "end": 0x51A630F,
        "label": "action-dispatch check_users<LiveAux> (0x51a60b0, 607 B)",
        "reloc_targets": {
            0x073: 0x64DFB50,
            0x183: 0x64DFB50,
            0x1E1: 0x57F8FF0,
            0x21C: 0x55FEFD0,
        },
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_node115() -> Path:
    candidates = []
    if os.environ.get("HL_NODE_115"):
        candidates.append(Path(os.environ["HL_NODE_115"]))
    candidates.extend(
        [
            ROOT / "artifacts" / "node" / "115" / "hl-node",
            Path("/srv/lfs-cache/hl-node-115"),
        ]
    )
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError("Node #115 binary not found")


def find_rustc() -> list[str]:
    if shutil.which("rustup"):
        r = subprocess.run(
            ["rustup", "which", "--toolchain", "1.95.0", "rustc"],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            return [r.stdout.strip()]
    rustc = shutil.which("rustc")
    if not rustc:
        raise FileNotFoundError("rustc not found")
    return [rustc]


def v2o(elf: bytes, va: int) -> int:
    (e_phoff,) = struct.unpack_from("<Q", elf, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    for i in range(e_phnum):
        p_type, _p_flags, p_off, p_vaddr, _p_paddr, p_filesz, _p_memsz, _ = (
            struct.unpack_from("<IIQQQQQQ", elf, e_phoff + i * e_phentsize)
        )
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_off + (va - p_vaddr)
    raise ValueError(f"VA {va:#x} not mapped in PT_LOAD")


def verify_fde_bounds(elf: bytes, start: int, end: int) -> None:
    (e_shoff,) = struct.unpack_from("<Q", elf, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = elf[secs[e_shstrndx][4] : secs[e_shstrndx][4] + secs[e_shstrndx][5]]
    sec_map = {shstr[s[0] : shstr.index(0, s[0])].decode(): s for s in secs}
    hdr = sec_map[".eh_frame_hdr"]
    eh = sec_map[".eh_frame"]
    h_va, h_off = hdr[3], hdr[4]
    _eh_ptr, fde_cnt = struct.unpack_from("<ii", elf, h_off + 4)
    tbl_off = h_off + 12
    lo, hi = 0, fde_cnt - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        init_rel, fde_rel = struct.unpack_from("<ii", elf, tbl_off + mid * 8)
        va = h_va + init_rel
        if va == start:
            fde_va = h_va + fde_rel
            fde_off = eh[4] + (fde_va - eh[3])
            pc_begin_rel, pc_range = struct.unpack_from("<ii", elf, fde_off + 8)
            pc_begin = (fde_va + 8) + pc_begin_rel
            if pc_begin != start or pc_begin + pc_range != end:
                raise AssertionError(
                    f"FDE mismatch for {start:#x}: got {pc_begin:#x}..{pc_begin + pc_range:#x}"
                )
            return
        if va < start:
            lo = mid + 1
        else:
            hi = mid - 1
    raise AssertionError(f"No .eh_frame FDE found at {start:#x}")


def extract_obj_symbols(obj_dir: Path, substr: str) -> list[dict]:
    found = []
    for obj in sorted(glob.glob(str(obj_dir / "*.o"))):
        d = Path(obj).read_bytes()
        (e_shoff,) = struct.unpack_from("<Q", d, 40)
        e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", d, 58)
        secs = [
            struct.unpack_from("<IIQQQQIIQQ", d, e_shoff + i * e_shentsize)
            for i in range(e_shnum)
        ]
        for s in secs:
            if s[1] != 2:
                continue
            strtab = d[secs[s[6]][4] : secs[s[6]][4] + secs[s[6]][5]]
            sym_count = s[5] // 24
            sym_names = []
            for idx in range(sym_count):
                st_name, _st_info, _st_other, _st_shndx, _st_val, _st_size = (
                    struct.unpack_from("<IBBHQQ", d, s[4] + idx * 24)
                )
                sym_names.append(strtab[st_name : strtab.index(0, st_name)].decode())
            for off in range(0, s[5], 24):
                st_name, st_info, _st_other, st_shndx, st_val, st_size = (
                    struct.unpack_from("<IBBHQQ", d, s[4] + off)
                )
                if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= e_shnum:
                    continue
                nm = strtab[st_name : strtab.index(0, st_name)].decode()
                if substr not in nm:
                    continue
                sec = secs[st_shndx]
                body = d[sec[4] + st_val : sec[4] + st_val + st_size]
                relocs = []
                for rr in secs:
                    if rr[1] == 4 and rr[7] == st_shndx:
                        for ro in range(0, rr[5], 24):
                            r_off, r_info, r_add = struct.unpack_from("<QQq", d, rr[4] + ro)
                            if st_val <= r_off < st_val + st_size:
                                r_sym = r_info >> 32
                                r_type = r_info & 0xFFFFFFFF
                                relocs.append(
                                    {
                                        "offset": r_off - st_val,
                                        "width": 4,
                                        "kind": r_type,
                                        "symbol": sym_names[r_sym]
                                        if r_sym < len(sym_names)
                                        else "",
                                        "addend": r_add,
                                    }
                                )
                relocs.sort(key=lambda r: r["offset"])
                found.append(
                    {
                        "symbol": nm,
                        "object": Path(obj).name,
                        "body": body,
                        "relocations": relocs,
                    }
                )
    return found


def build_all(rustc: list[str], work: Path, src_overrides: dict[str, str] | None = None) -> dict[str, list[dict]]:
    src_overrides = src_overrides or {}
    lib_dir = work / "libs"
    lib_dir.mkdir(parents=True, exist_ok=True)

    # 1. jem_abi rlib
    subprocess.run(
        rustc
        + [
            "--edition=2021",
            "-Copt-level=3",
            "-Crelocation-model=pie",
            "--crate-type=rlib",
            "--crate-name=jem_abi",
            str(JEM_ABI_RS),
            "-o",
            str(lib_dir / "libjem_abi.rlib"),
        ],
        check=True,
    )

    # 2. ext_abi rlib (embed-bitcode=no for real cross-crate ABI boundary)
    ext_src = work / "ext_abi.rs"
    ext_src.write_text(src_overrides.get("ext_abi.rs", (HARNESS_DIR / "ext_abi.rs").read_text()))
    subprocess.run(
        rustc
        + [
            "--edition=2021",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Crelocation-model=pie",
            "-Cembed-bitcode=no",
            "--crate-type=rlib",
            "--crate-name=ext_abi",
            str(ext_src),
            "-o",
            str(lib_dir / "libext_abi.rlib"),
        ],
        check=True,
    )

    results = {}
    for crate, substr in [
        ("set_rate", "8set_rate"),
        ("has_role", "8has_role"),
        ("check_users", "11check_users"),
    ]:
        out_dir = work / f"out_{crate}"
        out_dir.mkdir(parents=True, exist_ok=True)
        src_path = work / f"{crate}.rs"
        src_path.write_text(
            src_overrides.get(f"{crate}.rs", (HARNESS_DIR / f"{crate}.rs").read_text())
        )
        subprocess.run(
            rustc
            + RUSTC_FLAGS
            + [
                "-Clinker=true",
                "-Csave-temps",
                "-L",
                str(lib_dir),
                "--extern",
                f"jem_abi={lib_dir / 'libjem_abi.rlib'}",
                "--extern",
                f"ext_abi={lib_dir / 'libext_abi.rlib'}",
                f"--crate-name={crate}",
                str(src_path),
                "-o",
                str(out_dir / "bin"),
            ],
            check=True,
        )
        results[crate] = extract_obj_symbols(out_dir, substr)
    return results


def compare_body(built: bytes, target: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    masked = set()
    for r in relocs:
        for k in range(r["width"]):
            masked.add(r["offset"] + k)
    raw_eq = sum(1 for a, b in zip(built, target) if a == b)
    n = min(len(built), len(target))
    diffs = [i for i in range(n) if built[i] != target[i] and i not in masked]
    return raw_eq, len(diffs) + abs(len(built) - len(target)), diffs


def pick_best_symbol(candidates: list[dict], target_body: bytes, variant: str) -> dict:
    # For set_rate/check_users, distinguish noop/live/sim cleanly by symbol / exact match:
    # Note that NoopAux and SimAux are both zero-sized Aux types with identical Exchange offsets
    # (0xd98 / 0x37f0), whereas LiveAux shifts by +0xb70 (0x1908 / 0x4360).
    scored = []
    for c in candidates:
        raw_eq, non_reloc_diffs, _ = compare_body(c["body"], target_body, c["relocations"])
        scored.append((non_reloc_diffs, -raw_eq, c["symbol"], c))
    scored.sort(key=lambda x: (x[0], x[1], x[2]))
    # If sim_cgu emitted a distinct symbol for SimAux, prefer the 2nd zero-diff symbol for sim.
    if variant == "sim":
        zero_matches = [x[3] for x in scored if x[0] == 0]
        if len(zero_matches) >= 2:
            return zero_matches[1]
    return scored[0][3]


def run_rust_unit_tests(rustc: list[str], work: Path) -> list[str]:
    lib_dir = work / "test_libs"
    lib_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        rustc
        + [
            "--edition=2021",
            "-Copt-level=2",
            "--crate-type=rlib",
            "--crate-name=ext_abi",
            str(HARNESS_DIR / "ext_abi.rs"),
            "-o",
            str(lib_dir / "libext_abi.rlib"),
        ],
        check=True,
    )
    summaries = []
    for crate in ("set_rate", "has_role", "check_users"):
        test_bin = work / f"test_{crate}"
        subprocess.run(
            rustc
            + [
                "--edition=2021",
                "--test",
                "-L",
                str(lib_dir),
                "--extern",
                f"ext_abi={lib_dir / 'libext_abi.rlib'}",
                str(HARNESS_DIR / f"{crate}.rs"),
                "-o",
                str(test_bin),
            ],
            check=True,
        )
        out = subprocess.run([str(test_bin)], check=True, capture_output=True, text=True)
        for line in out.stdout.splitlines():
            if line.startswith("test result:"):
                summaries.append(f"{crate}: {line}")
    return summaries


def run_negative_controls(rustc: list[str], elf: bytes) -> list[dict]:
    controls = [
        (
            "set_rate_len_bound_100_to_99",
            "set_rate.rs",
            "if s.len() <= 100 {",
            "if s.len() <= 99 {",
            "set_rate",
            0x2BEFE20,
            0x2BF00E8,
        ),
        (
            "set_rate_live_aux_shift_b70_to_b78",
            "set_rate.rs",
            "pub struct LiveAux(pub [u64; 0xb70 / 8]);",
            "pub struct LiveAux(pub [u64; 0xb78 / 8]);",
            "set_rate",
            0x54CC950,
            0x54CCC18,
        ),
        (
            "has_role_invert_predicate",
            "has_role.rs",
            "map.get_role_val(key).is_some_and(|s| s.contains(addr))",
            "!map.get_role_val(key).is_some_and(|s| s.contains(addr))",
            "has_role",
            0x469DFB0,
            0x469E162,
        ),
        (
            "check_users_err_tag_0x24_to_0x25",
            "ext_abi.rs",
            "E24 = 0x24,",
            "E24 = 0x25,",
            "check_users",
            0x51A5E50,
            0x51A60AF,
        ),
        (
            "check_users_live_aux_shift_b70_to_b78",
            "check_users.rs",
            "pub struct LiveAux(pub [u64; 0xb70 / 8]);",
            "pub struct LiveAux(pub [u64; 0xb78 / 8]);",
            "check_users",
            0x51A60B0,
            0x51A630F,
        ),
    ]
    results = []
    for name, fname, old, new, crate, start, end in controls:
        orig = (HARNESS_DIR / fname).read_text()
        assert old in orig, f"mutation anchor missing in {fname}"
        mutated = orig.replace(old, new, 1)
        with tempfile.TemporaryDirectory() as td:
            res = build_all(rustc, Path(td), {fname: mutated})
            tgt = elf[v2o(elf, start) : v2o(elf, start) + (end - start)]
            best = min(
                (compare_body(c["body"], tgt, c["relocations"])[1] for c in res[crate])
            )
            if best == 0:
                raise AssertionError(f"Negative control {name} failed to break match!")
            results.append({"name": name, "min_non_reloc_diffs": best, "rejected": True})
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, offline.log, MANIFEST.sha256")
    args = ap.parse_args()

    node_path = find_node115()
    node_sha = sha256_file(node_path)
    if node_sha != NODE115_SHA256:
        raise AssertionError(f"Node #115 SHA-256 mismatch: {node_sha}")
    elf = node_path.read_bytes()

    rustc = find_rustc()
    rustc_ver = subprocess.check_output(rustc + ["--version"], text=True).strip()

    # Deterministic double-build in two independent temp dirs
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        b1 = build_all(rustc, Path(td1))
        b2 = build_all(rustc, Path(td2))
        unit_test_lines = run_rust_unit_tests(rustc, Path(td1))

    for crate in ("set_rate", "has_role", "check_users"):
        s1 = [(c["symbol"], sha256_bytes(c["body"]), c["relocations"]) for c in b1[crate]]
        s2 = [(c["symbol"], sha256_bytes(c["body"]), c["relocations"]) for c in b2[crate]]
        if s1 != s2:
            raise AssertionError(f"Non-deterministic build for {crate}")

    bodies = bytearray()
    records = []
    log_lines = [
        f"rustc: {rustc_ver}",
        f"target_sha256: {NODE115_SHA256}",
        f"flags: {' '.join(RUSTC_FLAGS)}",
        "deterministic_double_build: PASS",
    ]

    for spec in TARGETS:
        start, end = spec["start"], spec["end"]
        length = end - start
        verify_fde_bounds(elf, start, end)
        tgt_body = elf[v2o(elf, start) : v2o(elf, start) + length]
        chosen = pick_best_symbol(b1[spec["crate"]], tgt_body, spec["variant"])
        built_body = chosen["body"]
        relocs = []
        for r in chosen["relocations"]:
            off = r["offset"]
            if off not in spec["reloc_targets"]:
                raise AssertionError(f"Unexpected relocation offset {off:#x} in {spec['id']}")
            relocs.append(
                {
                    "offset": off,
                    "width": 4,
                    "kind": r["kind"],
                    "symbol": r["symbol"],
                    "addend": r["addend"],
                    "node_target": spec["reloc_targets"][off],
                }
            )
        if len(relocs) != len(spec["reloc_targets"]):
            raise AssertionError(
                f"Relocation count mismatch in {spec['id']}: {len(relocs)} vs {len(spec['reloc_targets'])}"
            )
        raw_eq, non_reloc_diffs, diff_offs = compare_body(built_body, tgt_body, relocs)
        if non_reloc_diffs != 0:
            raise AssertionError(
                f"{spec['id']} failed: len={len(built_body)}/{length} non_reloc_diffs={non_reloc_diffs} first={diff_offs[:10]}"
            )
        src_offset = len(bodies)
        bodies.extend(built_body)
        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": "action-dispatch",
            "dependency": "first-party",
            "source_kind": "clean-room rebuild",
            "start": start,
            "end": end,
            "target_body_sha256": sha256_bytes(tgt_body),
            "source_body_sha256": sha256_bytes(built_body),
            "source_offset": src_offset,
            "source_length": len(built_body),
            "raw_equal_bytes": raw_eq,
            "non_relocation_diffs": 0,
            "harness_symbol": chosen["symbol"],
            "relocations": relocs,
        }
        records.append(rec)
        log_lines.append(
            f"PASS {spec['id']}: {start:#x}..{end:#x} ({length} B), raw_eq={raw_eq}/{length}, relocs={len(relocs)}, non_reloc_diffs=0"
        )

    neg_controls = run_negative_controls(rustc, elf)
    for nc in neg_controls:
        log_lines.append(
            f"NEG_CONTROL PASS {nc['name']}: min_non_reloc_diffs={nc['min_non_reloc_diffs']}"
        )
    for ut in unit_test_lines:
        log_lines.append(f"RUST_TEST {ut}")

    payload = {
        "target_sha256": NODE115_SHA256,
        "rustc": rustc_ver,
        "flags": RUSTC_FLAGS,
        "total_bytes": sum(r["source_length"] for r in records),
        "total_raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "total_relocations": sum(len(r["relocations"]) for r in records),
        "deterministic_double_build": True,
        "negative_controls": neg_controls,
        "rust_unit_tests": unit_test_lines,
        "records": records,
    }

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bytes(bodies))
        (PACKET_DIR / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
        (PACKET_DIR / "offline.log").write_text("\n".join(log_lines) + "\n")

        manifest_files = [
            "README.md",
            "bodies.bin",
            "harness/check_users.rs",
            "harness/ext_abi.rs",
            "harness/has_role.rs",
            "harness/set_rate.rs",
            "offline.log",
            "records.json",
            "verify.py",
        ]
        manifest_lines = []
        for rel in sorted(manifest_files):
            p = PACKET_DIR / rel
            if not p.is_file():
                raise FileNotFoundError(f"Missing packet file for MANIFEST: {rel}")
            manifest_lines.append(f"{sha256_file(p)}  {rel}")
        (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n")

    print("\n".join(log_lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
