#!/usr/bin/env python3
"""Build and verify RE-007-i3920-dex-registry-abstraction-wave5 (5 FDEs, 7,137 B).

Clean-room #![forbid(unsafe_code)] Rust reconstruction of 5 uncovered Node #115
component:dex-registry functions:
- 2x Shape 2 Recording/Timed `with_dex` wrappers (0x558c4f0, 0x558e680; 1,938 B each)
- 3x Noop/Timed/Recording `reset_user` wrappers (0x2a88c90, 0x55890d0, 0x5589510; 1,087 B each)
Compiled offline with rustc 1.95.0 and repo-vendored tikv-jemallocator =0.6.0.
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
        "id": "node115-dex-registry-abs-w5-s2-rec-558c4f0",
        "label": "RecordingExchange::with_dex Shape 2 Action56 wrapper (0x558c4f0, 1,938 B)",
        "crate": "s2_rec",
        "symbol_hint": "with_dex",
        "logical_symbol": "s2_rec::State::with_dex",
        "variant": "s2_rec",
        "start": 0x558C4F0,
        "end": 0x558CC82,
    },
    {
        "id": "node115-dex-registry-abs-w5-s2-timed-558e680",
        "label": "TimedExchange::with_dex Shape 2 Action56 wrapper (0x558e680, 1,938 B)",
        "crate": "s2_timed",
        "symbol_hint": "with_dex",
        "logical_symbol": "s2_timed::State::with_dex",
        "variant": "s2_timed",
        "start": 0x558E680,
        "end": 0x558EE12,
    },
    {
        "id": "node115-dex-registry-abs-w5-reset-noop-2a88c90",
        "label": "NoopExchange::reset_user_abstraction perp+bole sweep (0x2a88c90, 1,087 B)",
        "crate": "reset_noop_timed",
        "symbol_hint": "reset_user",
        "logical_symbol": "reset_noop_timed::State::reset_user",
        "variant": "reset_noop",
        "start": 0x2A88C90,
        "end": 0x2A890CF,
    },
    {
        "id": "node115-dex-registry-abs-w5-reset-timed-55890d0",
        "label": "TimedExchange::reset_user_abstraction perp+bole sweep (0x55890d0, 1,087 B)",
        "crate": "reset_noop_timed",
        "symbol_hint": "reset_user",
        "logical_symbol": "reset_noop_timed::State::reset_user",
        "variant": "reset_timed",
        "start": 0x55890D0,
        "end": 0x558950F,
    },
    {
        "id": "node115-dex-registry-abs-w5-reset-rec-5589510",
        "label": "RecordingExchange::reset_user_abstraction perp+bole sweep (0x5589510, 1,087 B)",
        "crate": "reset_rec",
        "symbol_hint": "reset_user",
        "logical_symbol": "reset_rec::State::reset_user",
        "variant": "reset_rec",
        "start": 0x5589510,
        "end": 0x558994F,
    },
]

NEGATIVE_CONTROLS = [
    {
        "name": "s2_rec_dex_abs_offset_shift",
        "file": "s2_rec/src/main.rs",
        "old": "pub pad5: [u8; 0x4e1f - 0x1620],",
        "new": "pub pad5: [u8; 0x4e27 - 0x1620],",
        "target_id": "node115-dex-registry-abs-w5-s2-rec-558c4f0",
    },
    {
        "name": "reset_timed_perp_dexs_offset_shift",
        "file": "reset_noop_timed/src/main.rs",
        "old": "pub pad1: [u8; 0x7c0 - 0x670 - 0x78],",
        "new": "pub pad1: [u8; 0x7c8 - 0x670 - 0x78],",
        "target_id": "node115-dex-registry-abs-w5-reset-timed-55890d0",
    },
    {
        "name": "reset_rec_clearinghouse_pdi_offset_shift",
        "file": "reset_rec/src/main.rs",
        "old": "pub pad0: [u8; 0x50],",
        "new": "pub pad0: [u8; 0x48],",
        "target_id": "node115-dex-registry-abs-w5-reset-rec-5589510",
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


def parse_elf64_sections(blob: bytes) -> list[tuple[str, int, int, int, int, int, int]]:
    require(blob[:4] == b"\x7fELF" and blob[4] == 2 and blob[5] == 1, "not ELF64-LE")
    shoff = struct.unpack_from("<Q", blob, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", blob, shoff + shstrndx * shentsize + 24)
    shstr = blob[shstr_off : shstr_off + shstr_sz]
    out = []
    for i in range(shnum):
        base = shoff + i * shentsize
        sh_name, sh_type = struct.unpack_from("<II", blob, base)
        sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQQ", blob, base + 8)
        sh_link, sh_info = struct.unpack_from("<II", blob, base + 40)
        end_n = shstr.index(0, sh_name)
        name = shstr[sh_name:end_n].decode("utf-8", errors="replace")
        out.append((name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_node115_text() -> tuple[int, bytes]:
    require(NODE115_BIN.is_file(), f"missing Node #115 binary: {NODE115_BIN}")
    require(sha256_file(NODE115_BIN) == NODE115_SHA256, "Node #115 SHA-256 mismatch")
    blob = NODE115_BIN.read_bytes()
    for name, _t, addr, off, sz, _l, _i in parse_elf64_sections(blob):
        if name == ".text":
            return addr, blob[off : off + sz]
    raise RuntimeError(".text section not found in hl-node")


def find_cargo_and_rustc() -> tuple[list[str], str]:
    r = subprocess.run(["rustc", "--version"], capture_output=True, text=True)
    if r.returncode == 0 and "1.95.0" in r.stdout:
        return ["cargo"], r.stdout.strip()
    r = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True)
    require(r.returncode == 0 and "1.95.0" in r.stdout, f"rustc 1.95.0 required, got: {r.stdout} {r.stderr}")
    return ["cargo", "+1.95.0"], r.stdout.strip()


def build_workspace(
    harness_dir: Path,
    target_dir: Path,
    cargo_cmd: list[str],
    packages: list[str] | None = None,
) -> None:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-Csave-temps"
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
    require(r.returncode == 0, f"cargo build failed:\n{r.stdout}\n{r.stderr}")


def extract_from_deps(target_dir: Path, specs: list[dict]) -> dict[str, tuple[bytes, list[dict], str]]:
    deps_dir = target_dir / "release" / "deps"
    by_crate_key: dict[tuple[str, str], tuple[bytes, list[dict]]] = {}
    needed_keys = {(s["crate"], s["symbol_hint"]) for s in specs}

    for obj_path in sorted(deps_dir.glob("*.rcgu.o")):
        blob = obj_path.read_bytes()
        if blob[:4] != b"\x7fELF":
            continue
        sections = parse_elf64_sections(blob)
        by_name = {s[0]: s for s in sections}
        for crate_name, sym_hint in needed_keys:
            if not obj_path.name.startswith(crate_name + "-"):
                continue
            for sec_name, sh_type, _addr, sh_off, sh_sz, _link, _info in sections:
                if (
                    sh_type == 1
                    and sec_name.startswith(".text.")
                    and sym_hint in sec_name
                    and "inner" not in sec_name
                    and "closure" not in sec_name
                ):
                    raw = blob[sh_off : sh_off + sh_sz]
                    if len(raw) < 500:
                        continue
                    rela_name = ".rela" + sec_name
                    relocs = []
                    if rela_name in by_name:
                        _, r_type, _, r_off, r_sz, _, _ = by_name[rela_name]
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
                    key = (crate_name, sym_hint)
                    require(key not in by_crate_key, f"duplicate match for {key}")
                    by_crate_key[key] = (raw, relocs)

    found: dict[str, tuple[bytes, list[dict], str]] = {}
    for spec in specs:
        key = (spec["crate"], spec["symbol_hint"])
        require(key in by_crate_key, f"missing extracted symbol for {spec['id']} ({key})")
        raw, relocs = by_crate_key[key]
        found[spec["id"]] = (raw, relocs, spec["logical_symbol"])
    return found


def run_rust_unit_tests(harness_dir: Path, target_dir: Path, cargo_cmd: list[str]) -> list[str]:
    cmd = cargo_cmd + [
        "test",
        "--lib",
        "--bins",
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
    require(len(passed) >= 6, f"expected >=6 passing Rust unit tests, got {passed}")
    return sorted(passed)


def run_negative_controls(
    text_base: int,
    text_bytes: bytes,
    cargo_cmd: list[str],
    warm_target_dir: Path,
) -> list[dict]:
    spec_by_id = {s["id"]: s for s in SPECS}
    results = []
    abs_src_prefix = (ROOT / "src").as_posix() + "/"
    for ctl in NEGATIVE_CONTROLS:
        spec = spec_by_id[ctl["target_id"]]
        tgt = text_bytes[spec["start"] - text_base : spec["end"] - text_base]
        with tempfile.TemporaryDirectory(prefix="s6_w5_ctl_") as tmp:
            tmp_path = Path(tmp)
            h_copy = tmp_path / "harness"
            shutil.copytree(HARNESS_DIR, h_copy)
            ws_toml = h_copy / "Cargo.toml"
            ws_toml.write_text(ws_toml.read_text().replace("../../../../src/", abs_src_prefix))
            src_file = h_copy / ctl["file"]
            txt = src_file.read_text()
            require(ctl["old"] in txt, f"control pattern missing in {ctl['file']}")
            src_file.write_text(txt.replace(ctl["old"], ctl["new"], 1))
            deps_dir = warm_target_dir / "release" / "deps"
            for old_obj in deps_dir.glob(f"{spec['crate']}-*.rcgu.o"):
                old_obj.unlink()
            build_workspace(h_copy, warm_target_dir, cargo_cmd, packages=[spec["crate"]])
            extracted = extract_from_deps(warm_target_dir, [spec])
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

    with tempfile.TemporaryDirectory(prefix="s6_w5_b1_") as t1, tempfile.TemporaryDirectory(
        prefix="s6_w5_b2_"
    ) as t2:
        t1_path, t2_path = Path(t1), Path(t2)
        build_workspace(HARNESS_DIR, t1_path, cargo_cmd)
        build_workspace(HARNESS_DIR, t2_path, cargo_cmd)
        e1 = extract_from_deps(t1_path, SPECS)
        e2 = extract_from_deps(t2_path, SPECS)
        rust_tests = run_rust_unit_tests(HARNESS_DIR, t1_path, cargo_cmd)
        neg_controls = run_negative_controls(text_base, text_bytes, cargo_cmd, t2_path)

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
                    "path": "research/work-items/RE-007-i3920-dex-registry-abstraction-wave5/bodies.bin",
                    "encoding": "binary",
                    "offset": offset,
                    "length": size,
                    "body_sha256": sha256_bytes(raw1),
                },
                "source_kind": "rust-reconstructed",
                "boundary_basis": "eh_frame_fde",
                "evidence": "research/work-items/RE-007-i3920-dex-registry-abstraction-wave5/records.json",
                "harness_symbol": sym1,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_count": len(relocs1),
                "non_relocation_diffs": 0,
                "relocations": relocs1,
            }
        )

    require(deterministic, "double build was not deterministic")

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
        "vendored_crates": ["tikv-jemallocator =0.6.0"],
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
        "vendored_crates: tikv-jemallocator =0.6.0",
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
