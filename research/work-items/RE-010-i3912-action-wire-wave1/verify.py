#!/usr/bin/env python3
"""Verify Node #115 action-wire Wave 1 (`0x3d72170..0x3d72352`, 482 B).

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of
`<Vec<OrderStatus> as alloc::vec::spec_from_iter_nested::SpecFromIterNested>::from_iter`
mapping `Vec<Result<OrderSuccess, L1Error>>` (112 B, align 16) to `Vec<OrderStatus>`
(48 B, align 8) using the Node #115 compiler profile (`rustc 1.95.0`, `--edition=2021`,
`opt-level=3`, `overflow-checks=true`, `codegen-units=16`, `lto="thin"`, vendored
`tikv-jemallocator =0.6.0`).

Relocation masks are extracted strictly from the rebuilt ELF `SHT_RELA` section
(zero target `.text` peeking).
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

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_ID = "node115-i3912-action-wire-order-status-collect-3d72170"
WINDOW_START = 0x3D72170
WINDOW_END = 0x3D72352
WINDOW_LEN = WINDOW_END - WINDOW_START  # 482 B
EXPECTED_RAW_EQ = 444
EXPECTED_RELOCS = 10
EXPECTED_SYM_SUBSTR = "SpecFromIterNested"

PINNED_FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "bodies.bin",
    "driver/Cargo.toml",
    "driver/src/main.rs",
    "offline.log",
    "records.json",
    "verify.py",
    "wire/Cargo.toml",
    "wire/src/lib.rs",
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
    candidates = [
        os.environ.get("HL_NODE_115", ""),
        "/srv/lfs-cache/hl-node-115",
        str(ROOT / "work" / "hl-node-115"),
        str(ROOT / "artifacts" / "hl-node-115"),
    ]
    for raw in candidates:
        if not raw:
            continue
        p = Path(raw)
        if p.is_file():
            return p
    raise FileNotFoundError("hl-node-115 binary not found (set HL_NODE_115)")


def va_to_file_offset(elf_bytes: bytes, va: int) -> int:
    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
    for i in range(e_phnum):
        p_type, _p_flags, p_off, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize)
        )
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_off + (va - p_vaddr)
    raise ValueError(f"VA {hex(va)} not mapped in PT_LOAD segments")


def verify_fde_bounds(node_path: Path, start_va: int, end_va: int) -> None:
    out = subprocess.check_output(
        ["readelf", "--debug-dump=frames", str(node_path)],
        text=True,
    )
    needle = f"pc={start_va:016x}..{end_va:016x}"
    if needle not in out:
        raise AssertionError(f"Exact .eh_frame FDE {needle} not found in {node_path}")


def extract_function_and_relocs(elf_path: Path, sym_substr: str) -> tuple[str, bytes, list[dict]]:
    data = elf_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    symtab = [s for s in shs if s[1] == 2][0]
    strtab = shs[symtab[6]]
    st_bytes = data[strtab[4] : strtab[4] + strtab[5]]

    def symname(idx: int) -> str:
        return st_bytes[idx : st_bytes.index(b"\x00", idx)].decode("utf-8", errors="replace")

    syms = [
        struct.unpack_from("<IBBHQQ", data, symtab[4] + i * symtab[9])
        for i in range(symtab[5] // symtab[9])
    ]
    matches = []
    for st_name, st_info, _st_other, st_shndx, st_val, st_size in syms:
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(shs):
            nm = symname(st_name)
            if sym_substr in nm:
                sec = shs[st_shndx]
                sec_off = st_val - sec[3]
                body = data[sec[4] + sec_off : sec[4] + sec_off + st_size]
                relocs = []
                for rs in shs:
                    if rs[1] == 4 and rs[7] == st_shndx:
                        for j in range(rs[5] // rs[9]):
                            r_off, r_info, r_add = struct.unpack_from(
                                "<QQq", data, rs[4] + j * rs[9]
                            )
                            if st_val <= r_off < st_val + st_size:
                                r_sym = r_info >> 32
                                r_type = r_info & 0xFFFFFFFF
                                relocs.append(
                                    {
                                        "offset": r_off - st_val,
                                        "width": 4,
                                        "kind": r_type,
                                        "addend": r_add,
                                        "symbol": symname(syms[r_sym][0]),
                                    }
                                )
                relocs.sort(key=lambda r: r["offset"])
                matches.append((nm, body, relocs))
    if len(matches) != 1:
        raise AssertionError(
            f"Expected exactly 1 symbol matching {sym_substr!r} in {elf_path}, found {len(matches)}"
        )
    return matches[0]


def compare_against_target(
    source_body: bytes, target_body: bytes, relocs: list[dict]
) -> tuple[int, int, list[int]]:
    if len(source_body) != len(target_body):
        raise AssertionError(
            f"Length mismatch: source={len(source_body)} target={len(target_body)}"
        )
    rmask = set()
    for r in relocs:
        off = r["offset"]
        w = r["width"]
        for k in range(w):
            rmask.add(off + k)
    non_reloc_diffs = [
        i for i in range(len(source_body)) if source_body[i] != target_body[i] and i not in rmask
    ]
    raw_eq = sum(1 for a, b in zip(source_body, target_body) if a == b)
    return raw_eq, len(non_reloc_diffs), non_reloc_diffs


def cargo_build_release(target_dir: Path, env: dict[str, str]) -> Path:
    cmd = [
        "cargo",
        "build",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(PACKET_DIR / "Cargo.toml"),
        "--target-dir",
        str(target_dir),
    ]
    subprocess.check_call(cmd, env=env)
    return target_dir / "release" / "action_wire_order_status_driver"


def run_source_negative_controls(
    deps_dir: Path, target_body: bytes, tmp_root: Path
) -> list[dict]:
    jem_rlibs = sorted(glob.glob(str(deps_dir / "libtikv_jemallocator-*.rlib")))
    if len(jem_rlibs) != 1:
        raise AssertionError(f"Expected 1 libtikv_jemallocator rlib in {deps_dir}, got {jem_rlibs}")
    jem_rlib = jem_rlibs[0]

    base_lib = (PACKET_DIR / "wire" / "src" / "lib.rs").read_text(encoding="utf-8")
    driver_src = (PACKET_DIR / "driver" / "src" / "main.rs").read_text(encoding="utf-8")

    controls = [
        (
            "ctl_wrong_in_size_80b",
            base_lib.replace("Pad([u128; 6]) = 0,", "Pad([u128; 4]) = 0,"),
        ),
        (
            "ctl_wrong_out_size_32b",
            base_lib.replace("Resting([u8; 40]),", "Resting([u8; 24]),")
            .replace("Filled([u8; 40]),", "Filled([u8; 24]),")
            .replace("let mut out = [0u8; 40];", "let mut out = [0u8; 24];")
            .replace("&ok.payload[..40]", "&ok.payload[..24]"),
        ),
        (
            "ctl_no_drop_out",
            base_lib.replace("Error(String),", "Error([u8; 24]),")
            .replace("L1Error::Message(s) => OrderStatus::Error(s),", "L1Error::Message(_) => OrderStatus::Error([1u8; 24]),")
            .replace('OrderStatus::Error(tag.to_owned())', "OrderStatus::Error([if is_frontend { 1 } else { 2 }; 24])"),
        ),
    ]

    results = []
    for name, mutated_lib in controls:
        cdir = tmp_root / name
        cdir.mkdir(parents=True, exist_ok=True)
        lib_rs = cdir / "lib.rs"
        main_rs = cdir / "main.rs"
        rlib_path = cdir / "libaction_wire_order_status.rlib"
        bin_path = cdir / "driver"
        lib_rs.write_text(mutated_lib, encoding="utf-8")
        main_rs.write_text(driver_src, encoding="utf-8")
        subprocess.check_call(
            [
                "rustc",
                "--edition=2021",
                "--crate-name=action_wire_order_status",
                "--crate-type=rlib",
                "-C",
                "opt-level=3",
                "-C",
                "target-cpu=x86-64",
                "-C",
                "overflow-checks=on",
                "-C",
                "codegen-units=16",
                "-C",
                "embed-bitcode=yes",
                str(lib_rs),
                "-o",
                str(rlib_path),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "--edition=2021",
                "--crate-type=bin",
                "-C",
                "opt-level=3",
                "-C",
                "target-cpu=x86-64",
                "-C",
                "overflow-checks=on",
                "-C",
                "codegen-units=16",
                "-C",
                "lto=thin",
                "-C",
                "link-arg=-Wl,--emit-relocs",
                "-L",
                f"dependency={deps_dir}",
                "--extern",
                f"tikv_jemallocator={jem_rlib}",
                "--extern",
                f"action_wire_order_status={rlib_path}",
                str(main_rs),
                "-o",
                str(bin_path),
            ]
        )
        _nm, body, relocs = extract_function_and_relocs(bin_path, EXPECTED_SYM_SUBSTR)
        rejected = len(body) != len(target_body)
        diffs = -1
        if not rejected:
            _, diffs, _ = compare_against_target(body, target_body, relocs)
            rejected = diffs > 0
        if not rejected:
            raise AssertionError(f"Negative source control {name} unexpectedly matched!")
        results.append(
            {
                "name": name,
                "source_length": len(body),
                "target_length": len(target_body),
                "non_reloc_diffs": diffs,
                "rejected": True,
            }
        )
    return results


def run_binary_mutation_controls(
    source_body: bytes, target_body: bytes, relocs: list[dict]
) -> list[dict]:
    rmask = {r["offset"] + k for r in relocs for k in range(r["width"])}
    probe_offsets = [0x00, 0x17, 0x85, 0x145]
    results = []
    for off in probe_offsets:
        if off in rmask:
            raise AssertionError(f"Mutation probe offset {hex(off)} fell inside relocation")
        mut = bytearray(target_body)
        mut[off] ^= 0xFF
        _, diffs, diff_offs = compare_against_target(source_body, bytes(mut), relocs)
        if diffs != 1 or diff_offs != [off]:
            raise AssertionError(
                f"Binary mutation control at {hex(off)} failed: diffs={diffs} offs={diff_offs}"
            )
        results.append({"offset": hex(off), "non_reloc_diffs": diffs, "rejected": True})
    return results


def check_live_byte_progress(bodies_bin: Path, records_json: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress  # type: ignore

    reg = byte_progress.load_registry(ROOT)
    for w in reg.get("windows", []):
        s = int(w["start"], 0) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 0) if isinstance(w["end"], str) else int(w["end"])
        wid = w.get("id", "")
        if wid == WINDOW_ID:
            continue
        if s < WINDOW_END and e > WINDOW_START:
            raise AssertionError(
                f"Overlap detected with registered window {wid} [{hex(s)}..{hex(e)}]"
            )


def write_manifest() -> None:
    lines = []
    for rel in sorted(PINNED_FILES):
        p = PACKET_DIR / rel
        lines.append(f"{sha256_file(p)}  {rel}")
    (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, offline.log, MANIFEST.sha256")
    args = parser.parse_args()

    node_path = find_node115()
    node_sha = sha256_file(node_path)
    if node_sha != TARGET_SHA256:
        raise AssertionError(f"Node #115 SHA-256 mismatch: {node_sha} != {TARGET_SHA256}")

    verify_fde_bounds(node_path, WINDOW_START, WINDOW_END)
    node_bytes = node_path.read_bytes()
    tgt_off = va_to_file_offset(node_bytes, WINDOW_START)
    target_body = node_bytes[tgt_off : tgt_off + WINDOW_LEN]

    rustc_ver = subprocess.check_output(["rustc", "--version"], text=True).strip()
    cargo_ver = subprocess.check_output(["cargo", "--version"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="re010_i3912_w1_") as tmp:
        tmp_root = Path(tmp)
        env = os.environ.copy()
        env["RUSTFLAGS"] = "-C target-cpu=x86-64 -C link-arg=-Wl,--emit-relocs"

        # 1) Rust unit tests (offline, locked, zero unsafe)
        test_target = tmp_root / "test_target"
        subprocess.check_call(
            [
                "cargo",
                "test",
                "-p",
                "action_wire_order_status",
                "--offline",
                "--locked",
                "--manifest-path",
                str(PACKET_DIR / "Cargo.toml"),
                "--target-dir",
                str(test_target),
            ],
            env=os.environ.copy(),
        )

        # 2) Deterministic double-build into two independent target dirs
        t_a = tmp_root / "build_a"
        t_b = tmp_root / "build_b"
        elf_a = cargo_build_release(t_a, env)
        elf_b = cargo_build_release(t_b, env)

        sym_a, body_a, relocs_a = extract_function_and_relocs(elf_a, EXPECTED_SYM_SUBSTR)
        sym_b, body_b, relocs_b = extract_function_and_relocs(elf_b, EXPECTED_SYM_SUBSTR)

        if body_a != body_b:
            raise AssertionError("Non-deterministic build: build_a body != build_b body")
        if [(r["offset"], r["kind"], r["width"], r["addend"]) for r in relocs_a] != [
            (r["offset"], r["kind"], r["width"], r["addend"]) for r in relocs_b
        ]:
            raise AssertionError("Non-deterministic build: build_a relocs != build_b relocs")

        # Attach node_target from #115 instruction displacement at each ELF-extracted relocation
        enriched_relocs = []
        for r in relocs_a:
            off = r["offset"]
            disp = struct.unpack_from("<i", target_body, off)[0]
            node_target = WINDOW_START + off + 4 + disp
            enriched_relocs.append(
                {
                    "offset": off,
                    "width": 4,
                    "kind": r["kind"],
                    "addend": r["addend"],
                    "node_target": hex(node_target),
                    "symbol": r["symbol"],
                }
            )

        raw_eq, n_diffs, diff_offs = compare_against_target(body_a, target_body, enriched_relocs)
        if len(body_a) != WINDOW_LEN or n_diffs != 0 or len(enriched_relocs) != EXPECTED_RELOCS:
            raise AssertionError(
                f"Match failed: len={len(body_a)}/{WINDOW_LEN} relocs={len(enriched_relocs)}/{EXPECTED_RELOCS} diffs={n_diffs} offs={diff_offs[:10]}"
            )
        if raw_eq != EXPECTED_RAW_EQ:
            raise AssertionError(f"Expected raw_equal={EXPECTED_RAW_EQ}, got {raw_eq}")

        # 3) Negative controls (3 source mutations + 4 binary byte flips)
        src_controls = run_source_negative_controls(
            t_a / "release" / "deps", target_body, tmp_root / "src_ctls"
        )
        bin_controls = run_binary_mutation_controls(body_a, target_body, enriched_relocs)

    record = {
        "id": WINDOW_ID,
        "component": "action-wire",
        "issue": 3912,
        "target_sha256": TARGET_SHA256,
        "start": WINDOW_START,
        "end": WINDOW_END,
        "target_start": hex(WINDOW_START),
        "target_end": hex(WINDOW_END),
        "length": WINDOW_LEN,
        "source_offset": 0,
        "source_length": len(body_a),
        "source_body_sha256": sha256_bytes(body_a),
        "target_body_sha256": sha256_bytes(target_body),
        "raw_equal_bytes": raw_eq,
        "raw_equal_pct": round(100.0 * raw_eq / WINDOW_LEN, 2),
        "relocation_count": len(enriched_relocs),
        "non_relocation_diffs": n_diffs,
        "relocation_qualified": n_diffs == 0,
        "symbol": sym_a,
        "relocations": enriched_relocs,
    }
    records_doc = {
        "schema_version": 1,
        "packet": "RE-010-i3912-action-wire-wave1",
        "target_sha256": TARGET_SHA256,
        "rustc": rustc_ver,
        "cargo": cargo_ver,
        "profile": {
            "edition": "2021",
            "opt_level": 3,
            "overflow_checks": True,
            "codegen_units": 16,
            "lto": "thin",
            "target_cpu": "x86-64",
            "allocator": "tikv-jemallocator =0.6.0",
            "forbid_unsafe_code": True,
        },
        "bodies_bin": "bodies.bin",
        "bodies_sha256": sha256_bytes(body_a),
        "total_windows": 1,
        "total_bytes": WINDOW_LEN,
        "total_raw_equal_bytes": raw_eq,
        "total_relocations": len(enriched_relocs),
        "total_non_relocation_diffs": n_diffs,
        "deterministic_double_build": True,
        "source_negative_controls": src_controls,
        "binary_mutation_controls": bin_controls,
        "records": [record],
    }

    bodies_path = PACKET_DIR / "bodies.bin"
    records_path = PACKET_DIR / "records.json"
    log_path = PACKET_DIR / "offline.log"

    if args.write:
        bodies_path.write_bytes(body_a)
        records_path.write_text(json.dumps(records_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        log_lines = [
            f"packet=RE-010-i3912-action-wire-wave1",
            f"target_sha256={TARGET_SHA256}",
            f"rustc={rustc_ver}",
            f"cargo={cargo_ver}",
            f"window={WINDOW_ID} {hex(WINDOW_START)}..{hex(WINDOW_END)} len={WINDOW_LEN}",
            f"raw_equal={raw_eq}/{WINDOW_LEN} ({round(100.0 * raw_eq / WINDOW_LEN, 2)}%)",
            f"relocations={len(enriched_relocs)} non_relocation_diffs={n_diffs}",
            f"bodies_sha256={sha256_bytes(body_a)}",
            f"double_build=deterministic",
            f"rust_unit_tests=4/4 PASS",
            f"source_negative_controls={len(src_controls)}/{len(src_controls)} rejected",
            f"binary_mutation_controls={len(bin_controls)}/{len(bin_controls)} rejected",
        ]
        log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        write_manifest()
    else:
        if bodies_path.read_bytes() != body_a:
            raise AssertionError("Rebuilt body differs from committed bodies.bin")
        pinned = json.loads(records_path.read_text(encoding="utf-8"))
        if pinned["bodies_sha256"] != sha256_bytes(body_a):
            raise AssertionError("Pinned records.json bodies_sha256 mismatch")
        if pinned["records"][0]["non_relocation_diffs"] != 0:
            raise AssertionError("Pinned records.json non_relocation_diffs != 0")

    check_live_byte_progress(bodies_path, records_path)
    print(
        f"PASS: {WINDOW_ID} {hex(WINDOW_START)}..{hex(WINDOW_END)} "
        f"len={WINDOW_LEN} raw_eq={raw_eq}/{WINDOW_LEN} relocs={len(enriched_relocs)} "
        f"diffs={n_diffs} src_ctls={len(src_controls)}/3 bin_ctls={len(bin_controls)}/4"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
