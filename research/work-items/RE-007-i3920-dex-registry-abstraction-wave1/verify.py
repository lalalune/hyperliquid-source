#!/usr/bin/env python3
"""Build and verify RE-007-i3920-dex-registry-abstraction-wave1 (9 FDEs, 18,643 B).

Clean-room #![forbid(unsafe_code)] Rust reconstruction of 9 uncovered Node #115
component:dex-registry abstraction wrapper functions (Shape 3: Direct, Timed, and
Recording variants across u64, f64, and (bool, u32) clearinghouse mutations),
compiled offline with rustc 1.95.0 (0 external crates).
"""
from __future__ import annotations

import argparse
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
NODE115_BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

RELOC_TYPE_NAMES = {
    2: "R_X86_64_PC32",
    4: "R_X86_64_PLT32",
    9: "R_X86_64_GOTPCREL",
    41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}

SPECS = [
    {
        "id": "node115-dex-registry-abs-w1-direct-u64-2c2d6f0",
        "label": "Exchange::with_perp_ch_u64 Direct abstraction wrapper (0x2c2d6f0, 1,904 B)",
        "crate": "s3_direct",
        "symbol_hint": "shape3a_u64",
        "variant": "direct_u64",
        "start": 0x2C2D6F0,
        "end": 0x2C2DE60,
    },
    {
        "id": "node115-dex-registry-abs-w1-direct-f64-2c2f930",
        "label": "Exchange::with_perp_ch_f64 Direct abstraction wrapper (0x2c2f930, 1,891 B)",
        "crate": "s3_direct",
        "symbol_hint": "shape3b_f64",
        "variant": "direct_f64",
        "start": 0x2C2F930,
        "end": 0x2C30093,
    },
    {
        "id": "node115-dex-registry-abs-w1-direct-bool-u32-2c2cf50",
        "label": "Exchange::with_perp_ch_bool_u32 Direct abstraction wrapper (0x2c2cf50, 1,942 B)",
        "crate": "s3_direct",
        "symbol_hint": "shape3c_u32x2",
        "variant": "direct_bool_u32",
        "start": 0x2C2CF50,
        "end": 0x2C2D6E6,
    },
    {
        "id": "node115-dex-registry-abs-w1-timed-u64-556b3a0",
        "label": "TimedExchange::with_perp_ch_u64 abstraction wrapper (0x556b3a0, 2,133 B)",
        "crate": "s3_timed",
        "symbol_hint": "shape3a_u64",
        "variant": "timed_u64",
        "start": 0x556B3A0,
        "end": 0x556BBF5,
    },
    {
        "id": "node115-dex-registry-abs-w1-timed-f64-556fdf0",
        "label": "TimedExchange::with_perp_ch_f64 abstraction wrapper (0x556fdf0, 2,156 B)",
        "crate": "s3_timed",
        "symbol_hint": "shape3b_f64",
        "variant": "timed_f64",
        "start": 0x556FDF0,
        "end": 0x557065C,
    },
    {
        "id": "node115-dex-registry-abs-w1-timed-bool-u32-556ab20",
        "label": "TimedExchange::with_perp_ch_bool_u32 abstraction wrapper (0x556ab20, 2,164 B)",
        "crate": "s3_timed",
        "symbol_hint": "shape3c_u32x2",
        "variant": "timed_bool_u32",
        "start": 0x556AB20,
        "end": 0x556B394,
    },
    {
        "id": "node115-dex-registry-abs-w1-rec-u64-556bc00",
        "label": "RecordingExchange::with_perp_ch_u64 abstraction wrapper (0x556bc00, 2,133 B)",
        "crate": "s3_rec",
        "symbol_hint": "shape3a_u64",
        "variant": "rec_u64",
        "start": 0x556BC00,
        "end": 0x556C455,
    },
    {
        "id": "node115-dex-registry-abs-w1-rec-f64-556f580",
        "label": "RecordingExchange::with_perp_ch_f64 abstraction wrapper (0x556f580, 2,156 B)",
        "crate": "s3_rec",
        "symbol_hint": "shape3b_f64",
        "variant": "rec_f64",
        "start": 0x556F580,
        "end": 0x556FDEC,
    },
    {
        "id": "node115-dex-registry-abs-w1-rec-bool-u32-556a2a0",
        "label": "RecordingExchange::with_perp_ch_bool_u32 abstraction wrapper (0x556a2a0, 2,164 B)",
        "crate": "s3_rec",
        "symbol_hint": "shape3c_u32x2",
        "variant": "rec_bool_u32",
        "start": 0x556A2A0,
        "end": 0x556AB14,
    },
]

NEGATIVE_CONTROLS = [
    {
        "name": "timed_pdi_divisor_10000_to_10001",
        "file": "timed/src/main.rs",
        "old": "let pdi = asset / 10_000;",
        "new": "let pdi = asset / 10_001;",
        "target_id": "node115-dex-registry-abs-w1-timed-u64-556b3a0",
    },
    {
        "name": "rec_dex_abs_offset_shift",
        "file": "rec/src/main.rs",
        "old": "pub pad3: [u8; 0x1330 - 0x7ba],",
        "new": "pub pad3: [u8; 0x1338 - 0x7ba],",
        "target_id": "node115-dex-registry-abs-w1-rec-f64-556f580",
    },
    {
        "name": "direct_clearinghouse_zero_literal",
        "file": "direct/src/main.rs",
        "old": "self.perp_dexs.clearinghouse_mut_ool(pdi)",
        "new": "self.perp_dexs.clearinghouse_mut_ool(0)",
        "target_id": "node115-dex-registry-abs-w1-direct-bool-u32-2c2cf50",
    },
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_elf64_sections(blob: bytes) -> dict[str, tuple[int, int, int, int, int]]:
    """Return {name: (sh_type, sh_addr, sh_offset, sh_size, sh_info)} using stdlib struct."""
    require(len(blob) >= 64 and blob[:4] == b"\x7fELF", "not an ELF file")
    require(blob[4] == 2 and blob[5] == 1, "expected ELF64 little-endian")
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    require(e_shentsize == 64 and e_shnum > e_shstrndx, "invalid ELF64 section header table")
    shstr_off, shstr_sz = struct.unpack_from("<QQ", blob, e_shoff + e_shstrndx * 64 + 24)
    shstr = blob[shstr_off : shstr_off + shstr_sz]

    out: dict[str, tuple[int, int, int, int, int]] = {}
    for i in range(e_shnum):
        base = e_shoff + i * 64
        sh_name, sh_type = struct.unpack_from("<II", blob, base)
        sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", blob, base + 16)
        sh_info = struct.unpack_from("<I", blob, base + 44)[0]
        end = shstr.index(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace")
        out[name] = (sh_type, sh_addr, sh_offset, sh_size, sh_info)
    return out


def load_node115_text() -> tuple[int, bytes]:
    require(NODE115_BIN.is_file(), f"missing Node #115 binary at {NODE115_BIN}")
    require(sha256_file(NODE115_BIN) == NODE115_SHA256, "Node #115 SHA-256 mismatch")
    blob = NODE115_BIN.read_bytes()
    secs = parse_elf64_sections(blob)
    _, sh_addr, sh_offset, sh_size, _ = secs[".text"]
    return sh_addr, blob[sh_offset : sh_offset + sh_size]


def find_cargo_and_rustc() -> tuple[list[str], str]:
    if shutil.which("rustup"):
        r = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True)
        if r.returncode == 0 and "1.95.0" in r.stdout:
            return ["cargo", "+1.95.0"], r.stdout.strip()
    r = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True)
    require("1.95.0" in r.stdout, f"expected rustc 1.95.0, got: {r.stdout.strip()}")
    return ["cargo"], r.stdout.strip()


def build_workspace(
    harness_dir: Path,
    target_dir: Path,
    cargo_cmd: list[str],
    packages: list[str] | None = None,
) -> None:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-Csave-temps"
    env["CARGO_INCREMENTAL"] = "0"
    cmd = cargo_cmd + [
        "build",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(harness_dir / "Cargo.toml"),
        "--target-dir",
        str(target_dir),
    ]
    if packages:
        for pkg in packages:
            cmd.extend(["-p", pkg])
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(r.returncode == 0, f"cargo build failed:\n{r.stderr}")


def extract_from_deps(target_dir: Path, specs: list[dict]) -> dict[str, tuple[bytes, list[dict], str]]:
    deps_dir = target_dir / "release" / "deps"
    found: dict[str, tuple[bytes, list[dict], str]] = {}
    for obj in sorted(deps_dir.glob("*.rcgu.o")):
        blob = obj.read_bytes()
        if len(blob) < 64 or blob[:4] != b"\x7fELF":
            continue
        secs = parse_elf64_sections(blob)
        for sec_name, (sh_type, _addr, sh_offset, sh_size, _info) in secs.items():
            if sh_type != 1 or not sec_name.startswith(".text."):
                continue
            for spec in specs:
                if spec["crate"] in sec_name and spec["symbol_hint"] in sec_name:
                    raw = blob[sh_offset : sh_offset + sh_size]
                    rela_name = ".rela" + sec_name
                    relocs: list[dict] = []
                    if rela_name in secs:
                        r_type, _, r_off, r_sz, _ = secs[rela_name]
                        require(r_type == 4 and r_sz % 24 == 0, f"bad rela section {rela_name}")
                        for pos in range(r_off, r_off + r_sz, 24):
                            offset, r_info, addend = struct.unpack_from("<QQq", blob, pos)
                            kind = r_info & 0xFFFFFFFF
                            relocs.append(
                                {
                                    "offset": offset,
                                    "width": 4,
                                    "kind": kind,
                                    "addend": addend,
                                    "type": RELOC_TYPE_NAMES.get(kind, f"R_X86_64_{kind}"),
                                }
                            )
                    relocs.sort(key=lambda r: r["offset"])
                    sym = sec_name[len(".text.") :]
                    require(spec["id"] not in found, f"duplicate match for {spec['id']}")
                    found[spec["id"]] = (raw, relocs, sym)
    for spec in specs:
        require(spec["id"] in found, f"missing extracted symbol for {spec['id']}")
    return found


def run_rust_unit_tests(harness_dir: Path, target_dir: Path, cargo_cmd: list[str]) -> list[str]:
    cmd = cargo_cmd + [
        "test",
        "--offline",
        "--locked",
        "--manifest-path",
        str(harness_dir / "Cargo.toml"),
        "--target-dir",
        str(target_dir),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    require(r.returncode == 0, f"cargo test failed:\n{r.stdout}\n{r.stderr}")
    passed = []
    for line in r.stdout.splitlines():
        if line.startswith("test ") and line.endswith(" ... ok"):
            passed.append(line.split()[1])
    require(len(passed) >= 2, f"expected >=2 passing Rust unit tests, got {passed}")
    return sorted(passed)


def run_negative_controls(
    text_base: int,
    text_bytes: bytes,
    cargo_cmd: list[str],
) -> list[dict]:
    spec_by_id = {s["id"]: s for s in SPECS}
    results = []
    for ctl in NEGATIVE_CONTROLS:
        spec = spec_by_id[ctl["target_id"]]
        tgt = text_bytes[spec["start"] - text_base : spec["end"] - text_base]
        with tempfile.TemporaryDirectory(prefix="s6_w1_ctl_") as tmp:
            tmp_path = Path(tmp)
            h_copy = tmp_path / "harness"
            shutil.copytree(HARNESS_DIR, h_copy)
            src_file = h_copy / ctl["file"]
            txt = src_file.read_text()
            require(ctl["old"] in txt, f"control pattern missing in {ctl['file']}")
            src_file.write_text(txt.replace(ctl["old"], ctl["new"], 1))
            t_dir = tmp_path / "target"
            build_workspace(h_copy, t_dir, cargo_cmd, packages=[spec["crate"]])
            extracted = extract_from_deps(t_dir, [spec])
            raw, relocs, _ = extracted[spec["id"]]
            if len(raw) != len(tgt):
                reason = f"extent changed ({len(raw)} B vs {len(tgt)} B)"
                rejected = True
            else:
                cmp = byte_progress.compare(raw, tgt, relocs)
                n_diffs = len(cmp["non_relocation_difference_offsets"])
                rejected = (not cmp["relocation_qualified"]) or (n_diffs > 0)
                reason = f"{n_diffs} non-reloc byte diffs"
            require(rejected, f"negative control {ctl['name']} unexpectedly passed!")
            results.append(
                {
                    "name": ctl["name"],
                    "target_id": ctl["target_id"],
                    "rejected": True,
                    "reason": reason,
                }
            )
    return results


def build_and_verify(write_outputs: bool) -> dict:
    text_base, text_bytes = load_node115_text()
    cargo_cmd, rustc_version = find_cargo_and_rustc()

    with tempfile.TemporaryDirectory(prefix="s6_w1_b1_") as t1, tempfile.TemporaryDirectory(
        prefix="s6_w1_b2_"
    ) as t2:
        t1_path, t2_path = Path(t1), Path(t2)
        build_workspace(HARNESS_DIR, t1_path, cargo_cmd)
        build_workspace(HARNESS_DIR, t2_path, cargo_cmd)
        e1 = extract_from_deps(t1_path, SPECS)
        e2 = extract_from_deps(t2_path, SPECS)
        rust_tests = run_rust_unit_tests(HARNESS_DIR, t1_path, cargo_cmd)

    deterministic = True
    bodies = bytearray()
    records = []
    total_raw_eq = 0
    total_relocs = 0

    for spec in SPECS:
        raw1, relocs1, sym1 = e1[spec["id"]]
        raw2, relocs2, _sym2 = e2[spec["id"]]
        if raw1 != raw2 or relocs1 != relocs2:
            deterministic = False
        size = spec["end"] - spec["start"]
        require(len(raw1) == size, f"{spec['id']}: length {len(raw1)} != {size}")
        tgt = text_bytes[spec["start"] - text_base : spec["end"] - text_base]
        cmp = byte_progress.compare(raw1, tgt, relocs1)
        require(cmp["relocation_qualified"], f"{spec['id']} failed relocation_qualified")
        require(
            len(cmp["non_relocation_difference_offsets"]) == 0,
            f"{spec['id']} has non-reloc diffs: {cmp['non_relocation_difference_offsets'][:8]}",
        )
        # In-memory binary mutation control: flip first non-reloc byte and confirm rejection.
        reloc_set = {r["offset"] + k for r in relocs1 for k in range(r["width"])}
        flip_idx = next(i for i in range(len(raw1)) if i not in reloc_set)
        mut = bytearray(raw1)
        mut[flip_idx] ^= 0xFF
        mut_cmp = byte_progress.compare(bytes(mut), tgt, relocs1)
        require(not mut_cmp["relocation_qualified"], f"{spec['id']} mutation control not rejected")

        offset = len(bodies)
        bodies.extend(raw1)
        total_raw_eq += cmp["raw_equal_bytes"]
        total_relocs += len(relocs1)
        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "dex-registry",
                "target": "node115",
                "variant": spec["variant"],
                "start": spec["start"],
                "end": spec["end"],
                "size": size,
                "target_body_sha256": sha256_bytes(tgt),
                "source_body_sha256": sha256_bytes(raw1),
                "source_offset": offset,
                "source_length": size,
                "source": {
                    "path": "research/work-items/RE-007-i3920-dex-registry-abstraction-wave1/bodies.bin",
                    "encoding": "binary",
                    "offset": offset,
                    "length": size,
                    "body_sha256": sha256_bytes(raw1),
                },
                "source_kind": "rust-reconstructed",
                "boundary_basis": "eh_frame_fde",
                "evidence": "research/work-items/RE-007-i3920-dex-registry-abstraction-wave1/records.json",
                "harness_symbol": sym1,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_count": len(relocs1),
                "non_relocation_diffs": 0,
                "relocations": relocs1,
            }
        )

    require(deterministic, "double build was not deterministic")
    neg_controls = run_negative_controls(text_base, text_bytes, cargo_cmd)

    payload = {
        "target_sha256": NODE115_SHA256,
        "component": "dex-registry",
        "issue": 3920,
        "rustc": rustc_version,
        "flags": [
            "--release",
            "--offline",
            "--locked",
            "opt-level=3",
            "lto=thin",
            "codegen-units=16",
            "overflow-checks=true",
            "-Csave-temps",
        ],
        "external_crates": 0,
        "total_windows": len(records),
        "total_bytes": len(bodies),
        "total_raw_equal_bytes": total_raw_eq,
        "total_relocations": total_relocs,
        "deterministic_double_build": deterministic,
        "rust_unit_tests": rust_tests,
        "negative_controls": neg_controls,
        "records": records,
    }

    bodies_bytes = bytes(bodies)
    records_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    lines = [
        f"target_sha256: {NODE115_SHA256}",
        f"rustc: {rustc_version}",
        "external_crates: 0",
        f"deterministic_double_build: {deterministic}",
        f"rust_unit_tests: {len(rust_tests)} passed ({', '.join(rust_tests)})",
        f"total_windows: {len(records)}",
        f"total_bytes: {len(bodies_bytes)}",
        f"total_raw_equal_bytes: {total_raw_eq}",
        f"total_relocations: {total_relocs}",
        f"bodies_sha256: {sha256_bytes(bodies_bytes)}",
    ]
    for rec in records:
        lines.append(
            f"  OK {rec['id']} {rec['start']:#x}..{rec['end']:#x} "
            f"({rec['size']} B, raw_eq={rec['raw_equal_bytes']}, relocs={rec['relocation_count']}, diffs=0)"
        )
    for ctl in neg_controls:
        lines.append(f"  NEG_CTL_REJECTED {ctl['name']} ({ctl['target_id']}): {ctl['reason']}")
    offline_log_text = "\n".join(lines) + "\n"

    if write_outputs:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_bytes)
        (PACKET_DIR / "records.json").write_text(records_text)
        (PACKET_DIR / "offline.log").write_text(offline_log_text)
        write_manifest()
    else:
        require((PACKET_DIR / "bodies.bin").read_bytes() == bodies_bytes, "bodies.bin drift")
        saved = json.loads((PACKET_DIR / "records.json").read_text())
        require(saved == payload, "records.json drift")

    return payload


def write_manifest() -> None:
    entries = []
    for path in sorted(PACKET_DIR.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(PACKET_DIR).as_posix()
        if rel == "MANIFEST.sha256" or "__pycache__" in rel or rel.endswith(".pyc"):
            continue
        entries.append(f"{sha256_file(path)}  {rel}")
    (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(entries) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, offline.log, MANIFEST.sha256")
    args = ap.parse_args()
    payload = build_and_verify(write_outputs=args.write)
    print(
        f"PASS: {payload['total_windows']} windows, {payload['total_bytes']} B "
        f"({payload['total_raw_equal_bytes']} raw-equal, {payload['total_relocations']} relocs, 0 non-reloc diffs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
