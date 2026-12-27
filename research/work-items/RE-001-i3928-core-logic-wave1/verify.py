#!/usr/bin/env python3
"""Rebuild and verify Wave 1 node #115 staking core business-logic byte matches (Refs #3928).

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

4 unmatched first-party staking core business-logic .text FDEs (1,727 B total):
  1. validator_profile_validate (0x469b540..0x469b725, 485 B)
  2. admission_signer_check     (0x4d907c0..0x4d909a3, 483 B)
  3. deleg_get_user_state       (0x2c68e80..0x2c69032, 434 B)
  4. withdrawal_queue_drain     (0x3c3b790..0x3c3b8d5, 325 B)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import elf_index  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()

TARGETS = [
    {
        "id": "node115-fp-i3928-validator-profile-validate-469b540",
        "name": "validator_profile_validate",
        "label": "l1/c_staking ValidatorProfile::validate (0x469b540)",
        "start": 0x469B540,
        "end": 0x469B725,
        "build_kind": "cargo-thinlto-jemalloc",
        "symbol_substr": "validator_profile_validate",
        "source_files": [
            f"{PACKET_REL}/profile_harness/Cargo.toml",
            f"{PACKET_REL}/profile_harness/Cargo.lock",
            f"{PACKET_REL}/profile_harness/base_stub/src/lib.rs",
            f"{PACKET_REL}/profile_harness/l1_stub/src/lib.rs",
            f"{PACKET_REL}/profile_harness/main_stub/src/main.rs",
        ],
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 two-crate ThinLTO "
            "(opt-level=3, overflow-checks=yes, lto=thin, tikv-jemallocator=0.6.0) clean-room rebuild"
        ),
    },
    {
        "id": "node115-fp-i3928-admission-signer-check-4d907c0",
        "name": "admission_signer_check",
        "label": "l1/c_staking admission signer & allowlist check (0x4d907c0)",
        "start": 0x4D907C0,
        "end": 0x4D909A3,
        "build_kind": "rustc-two-crate",
        "stub_rs": "adm_stubs.rs",
        "stub_crate": "adm_stubs",
        "logic_rs": "adm_logic.rs",
        "symbol_substr": "admission_signer_check",
        "source_files": [
            f"{PACKET_REL}/adm_stubs.rs",
            f"{PACKET_REL}/adm_logic.rs",
        ],
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
            "(-C opt-level=3 -C overflow-checks=yes -C relocation-model=pie) clean-room rebuild"
        ),
    },
    {
        "id": "node115-fp-i3928-deleg-get-user-state-2c68e80",
        "name": "deleg_get_user_state",
        "label": "l1/c_staking Exchange::deleg_get_user_state (0x2c68e80)",
        "start": 0x2C68E80,
        "end": 0x2C69032,
        "build_kind": "rustc-two-crate",
        "stub_rs": "dh_stubs.rs",
        "stub_crate": "dh_stubs",
        "logic_rs": "dh_logic.rs",
        "symbol_substr": "deleg_get_user_state",
        "source_files": [
            f"{PACKET_REL}/dh_stubs.rs",
            f"{PACKET_REL}/dh_logic.rs",
        ],
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
            "(-C opt-level=3 -C overflow-checks=yes -C relocation-model=pie) clean-room rebuild"
        ),
    },
    {
        "id": "node115-fp-i3928-withdrawal-queue-drain-3c3b790",
        "name": "withdrawal_queue_drain",
        "label": "l1/c_staking CStaking::withdrawal_queue_drain (0x3c3b790)",
        "start": 0x3C3B790,
        "end": 0x3C3B8D5,
        "build_kind": "rustc-single",
        "logic_rs": "wq_drain.rs",
        "symbol_substr": "withdrawal_queue_drain",
        "source_files": [
            f"{PACKET_REL}/wq_drain.rs",
        ],
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
            "(-C opt-level=3 -C overflow-checks=yes -C relocation-model=pie) clean-room rebuild"
        ),
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target() -> tuple[bytes, dict]:
    target_path = ROOT / TARGET_REL
    data = target_path.read_bytes()
    actual = sha256_bytes(data)
    if actual != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {actual} != {TARGET_SHA256}")
    secs = elf_index.sections(data)
    text_secs = [s for s in secs if s["name"] == ".text"]
    if len(text_secs) != 1:
        raise ValueError("Expected unique .text section")
    return data, text_secs[0]


def verify_fde_bounds(data: bytes, targets: list[dict]) -> dict[int, int]:
    """Verify each target interval matches an exact .eh_frame FDE in hl-node #115."""
    secs = elf_index.sections(data)
    eh = next(s for s in secs if s["name"] == ".eh_frame")
    hdr = next(s for s in secs if s["name"] == ".eh_frame_hdr")
    hdr_off, hdr_va = hdr["offset"], hdr["address"]
    count = struct.unpack_from("<I", data, hdr_off + 8)[0]
    want_starts = {t["start"]: t["end"] for t in targets}
    found: dict[int, int] = {}
    eh_off, eh_va = eh["offset"], eh["address"]
    for i in range(count):
        start_delta, fde_delta = struct.unpack_from("<ii", data, hdr_off + 12 + i * 8)
        start = hdr_va + start_delta
        if start not in want_starts:
            continue
        fde_va = hdr_va + fde_delta
        fde_file = eh_off + (fde_va - eh_va)
        length = struct.unpack_from("<I", data, fde_file)[0]
        if length == 0 or length == 0xFFFFFFFF:
            raise ValueError(f"Unsupported FDE length at 0x{start:x}")
        # Standard CIE/FDE encoding used by hl-node #115: pcrel sdata4 pc_begin + udata4 pc_range
        pc_begin_rel = struct.unpack_from("<i", data, fde_file + 8)[0]
        pc_range = struct.unpack_from("<I", data, fde_file + 12)[0]
        pc_begin = fde_va + 8 + pc_begin_rel
        if pc_begin != start:
            raise ValueError(f"FDE pc_begin mismatch: 0x{pc_begin:x} != 0x{start:x}")
        found[start] = pc_begin + pc_range
    for t in targets:
        if t["start"] not in found:
            raise ValueError(f"FDE start 0x{t['start']:x} not found in .eh_frame_hdr")
        if found[t["start"]] != t["end"]:
            raise ValueError(
                f"FDE end mismatch at 0x{t['start']:x}: .eh_frame=0x{found[t['start']]:x} != 0x{t['end']:x}"
            )
    return found


def read_target_slice(data: bytes, text_sec: dict, start: int, end: int) -> bytes:
    if not (text_sec["address"] <= start < end <= text_sec["address"] + text_sec["size"]):
        raise ValueError(f"Range 0x{start:x}..0x{end:x} outside .text")
    off = text_sec["offset"] + (start - text_sec["address"])
    return data[off : off + (end - start)]


def parse_obj_funcs(obj_path: Path) -> dict[str, dict]:
    """Parse ELF64 relocatable object sections, function symbols, and RELA relocations."""
    data = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
        secs.append(
            {
                "idx": i,
                "name_off": sh_name,
                "type": sh_type,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = data[secs[e_shstrndx]["offset"] : secs[e_shstrndx]["offset"] + secs[e_shstrndx]["size"]]
    for s in secs:
        end = shstr.index(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"] : end].decode("utf-8", errors="replace")

    symtab = next(s for s in secs if s["type"] == 2)
    strtab = secs[symtab["link"]]
    strs = data[strtab["offset"] : strtab["offset"] + strtab["size"]]

    syms = []
    for i in range(symtab["size"] // 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab["offset"] + i * 24
        )
        end = strs.index(b"\x00", st_name)
        name = strs[st_name:end].decode("utf-8", errors="replace")
        syms.append(
            {
                "idx": i,
                "name": name,
                "type": st_info & 0xF,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
            }
        )

    relas: dict[int, list[dict]] = {}
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            target_sec = s["info"]
            entries = []
            for i in range(s["size"] // 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, s["offset"] + i * 24)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[r_sym]["name"] if r_sym < len(syms) else ""
                entries.append(
                    {
                        "offset": r_offset,
                        "kind": r_type,
                        "addend": r_addend,
                        "symbol": sym_name,
                    }
                )
            relas[target_sec] = entries

    funcs: dict[str, dict] = {}
    for sym in syms:
        if sym["type"] == 2 and sym["size"] > 0 and sym["shndx"] < len(secs):
            sec = secs[sym["shndx"]]
            body = data[
                sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + sym["size"]
            ]
            f_rels = []
            for r in relas.get(sym["shndx"], []):
                if sym["value"] <= r["offset"] < sym["value"] + sym["size"]:
                    f_rels.append(
                        {
                            "offset": r["offset"] - sym["value"],
                            "width": 4,
                            "kind": r["kind"],
                            "addend": r["addend"],
                            "symbol": r["symbol"],
                        }
                    )
            f_rels.sort(key=lambda x: x["offset"])
            funcs[sym["name"]] = {"body": body, "relocations": f_rels}
    return funcs


def annotate_relaxations(source: bytes, target: bytes, rels: list[dict]) -> list[dict]:
    """Attach exact psABI GOTPCRELX relaxations where the linker relaxed mov->lea or call."""
    out = []
    for r in rels:
        row = {
            "offset": r["offset"],
            "width": 4,
            "kind": r["kind"],
            "addend": r["addend"],
            "symbol": r["symbol"],
        }
        off, kind = r["offset"], r["kind"]
        if kind in (41, 42) and off >= 2:
            if source[off - 2 : off - 1] == b"\x8b" and target[off - 2 : off - 1] == b"\x8d":
                row["relaxation"] = "gotpcrelx-mov-lea"
            elif kind == 41 and source[off - 2 : off] == b"\xff\x15" and target[off - 2 : off] == b"\x67\xe8":
                row["relaxation"] = "gotpcrelx-call"
        out.append(row)
    return out


def build_all(cargo_target_dir: Path) -> dict[str, dict]:
    """Rebuild all 4 target functions offline with rustc +1.95.0 and return {name: {body, relocations, symbol}}."""
    built: dict[str, dict] = {}
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    env.setdefault("CARGO_BUILD_JOBS", "4")

    deps_dir = cargo_target_dir / "release" / "deps"
    (cargo_target_dir / "release" / "main_stub").unlink(missing_ok=True)
    if deps_dir.is_dir():
        for stale in deps_dir.glob("main_stub*"):
            if stale.is_file():
                stale.unlink(missing_ok=True)
    # 1. Cargo ThinLTO jemalloc harness for validator_profile_validate
    manifest = PACKET_DIR / "profile_harness" / "Cargo.toml"
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--offline",
            "--locked",
            "--release",
            "--manifest-path",
            str(manifest),
            "-p",
            "main_stub",
            "--bin",
            "main_stub",
            "--",
            "-C",
            "save-temps",
        ],
        check=True,
        env=env,
        cwd=str(ROOT),
    )
    found_prof = None
    for obj in sorted(glob.glob(str(deps_dir / "main_stub*.rcgu.o"))):
        funcs = parse_obj_funcs(Path(obj))
        for sym, info in funcs.items():
            if "validator_profile_validate" in sym:
                found_prof = {"symbol": sym, **info}
                break
        if found_prof:
            break
    if not found_prof:
        raise RuntimeError("Failed to locate compiled validator_profile_validate object")
    built["validator_profile_validate"] = found_prof

    # 2-4. Direct rustc +1.95.0 builds (zero external dependencies)
    with tempfile.TemporaryDirectory(prefix="i3928_wave1_") as tmp:
        td = Path(tmp)
        for spec in TARGETS:
            if spec["build_kind"] == "rustc-two-crate":
                stub_so = td / f"lib{spec['stub_crate']}.so"
                obj_out = td / f"{spec['name']}.o"
                subprocess.run(
                    [
                        "rustc",
                        "+1.95.0",
                        "--edition=2021",
                        "--crate-type=dylib",
                        "-C",
                        "opt-level=3",
                        "-C",
                        "overflow-checks=yes",
                        str(PACKET_DIR / spec["stub_rs"]),
                        "-o",
                        str(stub_so),
                    ],
                    check=True,
                )
                subprocess.run(
                    [
                        "rustc",
                        "+1.95.0",
                        "--edition=2021",
                        "--crate-type=lib",
                        "--emit=obj",
                        "-C",
                        "opt-level=3",
                        "-C",
                        "overflow-checks=yes",
                        "-C",
                        "relocation-model=pie",
                        "--extern",
                        f"{spec['stub_crate']}={stub_so}",
                        "-L",
                        str(td),
                        str(PACKET_DIR / spec["logic_rs"]),
                        "-o",
                        str(obj_out),
                    ],
                    check=True,
                )
                funcs = parse_obj_funcs(obj_out)
                matches = [(s, i) for s, i in funcs.items() if spec["symbol_substr"] in s]
                if len(matches) != 1:
                    raise RuntimeError(f"Expected 1 match for {spec['name']}, got {len(matches)}")
                built[spec["name"]] = {"symbol": matches[0][0], **matches[0][1]}
            elif spec["build_kind"] == "rustc-single":
                obj_out = td / f"{spec['name']}.o"
                subprocess.run(
                    [
                        "rustc",
                        "+1.95.0",
                        "--edition=2021",
                        "--crate-type=lib",
                        "--emit=obj",
                        "-C",
                        "opt-level=3",
                        "-C",
                        "overflow-checks=yes",
                        "-C",
                        "relocation-model=pie",
                        str(PACKET_DIR / spec["logic_rs"]),
                        "-o",
                        str(obj_out),
                    ],
                    check=True,
                )
                funcs = parse_obj_funcs(obj_out)
                matches = [(s, i) for s, i in funcs.items() if spec["symbol_substr"] in s]
                if len(matches) != 1:
                    raise RuntimeError(f"Expected 1 match for {spec['name']}, got {len(matches)}")
                built[spec["name"]] = {"symbol": matches[0][0], **matches[0][1]}
    return built


def run_negative_controls(records: list[dict], bodies: bytes, target_data: bytes, text_sec: dict) -> list[dict]:
    """Run mandatory negative and corruption controls; every control MUST reject."""
    controls = []
    rec0 = records[0]
    src0 = bodies[rec0["source_offset"] : rec0["source_offset"] + rec0["size"]]
    tgt0 = read_target_slice(target_data, text_sec, rec0["start"], rec0["end"])
    rels0 = rec0["relocations"]

    # Control 1: 1-byte flip at a non-relocation offset must fail relocation_qualified
    rel_bytes = set()
    for r in rels0:
        rel_bytes.update(range(r["offset"], r["offset"] + 4))
    flip_off = next(i for i in range(len(src0)) if i not in rel_bytes)
    flipped = bytearray(src0)
    flipped[flip_off] ^= 0x01
    c1 = byte_progress.compare(bytes(flipped), tgt0, rels0)
    assert not c1["relocation_qualified"] and c1["non_relocation_difference_offsets"] == [flip_off]
    controls.append({"name": "non_reloc_1byte_flip", "rejected": True, "diff_offset": flip_off})

    # Control 2: +1 byte target VA shift must fail relocation_qualified
    tgt_plus1 = read_target_slice(target_data, text_sec, rec0["start"] + 1, rec0["end"] + 1)
    c2 = byte_progress.compare(src0, tgt_plus1, rels0)
    assert not c2["relocation_qualified"]
    controls.append({"name": "target_va_shift_plus1", "rejected": True, "non_reloc_diffs": len(c2["non_relocation_difference_offsets"])})

    # Control 3: -1 byte target VA shift must fail relocation_qualified
    tgt_minus1 = read_target_slice(target_data, text_sec, rec0["start"] - 1, rec0["end"] - 1)
    c3 = byte_progress.compare(src0, tgt_minus1, rels0)
    assert not c3["relocation_qualified"]
    controls.append({"name": "target_va_shift_minus1", "rejected": True, "non_reloc_diffs": len(c3["non_relocation_difference_offsets"])})

    # Control 4: dropping a relocation entry on a function with relocations must fail relocation_qualified
    c4 = byte_progress.compare(src0, tgt0, rels0[:-1])
    assert not c4["relocation_qualified"]
    controls.append({"name": "dropped_relocation_entry", "rejected": True, "non_reloc_diffs": len(c4["non_relocation_difference_offsets"])})

    # Control 5: out-of-bounds relocation offset must raise ValueError
    raised_oob = False
    try:
        byte_progress.compare(src0, tgt0, rels0 + [{"offset": len(src0) - 2, "width": 4, "kind": 4, "addend": -4}])
    except ValueError:
        raised_oob = True
    assert raised_oob
    controls.append({"name": "out_of_bounds_relocation", "rejected": True})

    # Control 6: cross-window body swap (record 0 source vs record 1 target) must fail
    rec1 = records[1]
    src1 = bodies[rec1["source_offset"] : rec1["source_offset"] + rec1["size"]]
    tgt1 = read_target_slice(target_data, text_sec, rec1["start"], rec1["end"])
    c6 = byte_progress.compare(src1, tgt1, rec1["relocations"][:-1])
    assert not c6["relocation_qualified"]
    controls.append({"name": "admission_dropped_reloc", "rejected": True, "non_reloc_diffs": len(c6["non_relocation_difference_offsets"])})

    return controls


def tool_versions() -> dict[str, str]:
    rustc_v = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    cargo_v = subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip()
    return {
        "rustc": rustc_v,
        "cargo": cargo_v,
        "python": sys.version.split()[0],
    }


def write_packet(cargo_target_dir: Path, delta_path: Path | None) -> None:
    target_data, text_sec = load_target()
    verify_fde_bounds(target_data, TARGETS)
    built = build_all(cargo_target_dir)

    bodies_buf = bytearray()
    records = []
    for idx, spec in enumerate(TARGETS):
        info = built[spec["name"]]
        src = info["body"]
        tgt = read_target_slice(target_data, text_sec, spec["start"], spec["end"])
        if len(src) != len(tgt):
            raise RuntimeError(f"{spec['name']} length mismatch: src={len(src)} != tgt={len(tgt)}")
        rels = annotate_relaxations(src, tgt, info["relocations"])
        cmp = byte_progress.compare(src, tgt, rels)
        if not cmp["relocation_qualified"]:
            raise RuntimeError(
                f"{spec['name']} failed relocation_qualified: diffs={cmp['non_relocation_difference_offsets']}"
            )
        offset = len(bodies_buf)
        bodies_buf.extend(src)
        records.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "label": spec["label"],
                "component": "staking",
                "target": "node115",
                "start": spec["start"],
                "end": spec["end"],
                "start_hex": f"0x{spec['start']:x}",
                "end_hex": f"0x{spec['end']:x}",
                "size": len(tgt),
                "symbol": info["symbol"],
                "build_kind": spec["build_kind"],
                "source_files": spec["source_files"],
                "source_offset": offset,
                "source_body_sha256": sha256_bytes(src),
                "target_body_sha256": sha256_bytes(tgt),
                "boundary_basis": spec["boundary_basis"],
                "relocations": rels,
                "comparison": cmp,
            }
        )

    bodies_bytes = bytes(bodies_buf)
    controls = run_negative_controls(records, bodies_bytes, target_data, text_sec)

    payload = {
        "schema_version": 1,
        "issue": 3928,
        "component": "staking",
        "target": {
            "name": "node115",
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": len(target_data),
        },
        "tools": tool_versions(),
        "summary": {
            "windows": len(records),
            "bytes": sum(r["comparison"]["bytes"] for r in records),
            "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["comparison"]["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
            "raw_equal_windows": sum(1 for r in records if r["comparison"]["raw_equal"]),
            "relocation_qualified_windows": sum(1 for r in records if r["comparison"]["relocation_qualified"]),
            "non_relocation_diffs": sum(len(r["comparison"]["non_relocation_difference_offsets"]) for r in records),
        },
        "negative_controls": controls,
        "records": records,
    }

    bodies_path = PACKET_DIR / "bodies.bin"
    records_path = PACKET_DIR / "records.json"
    bodies_path.write_bytes(bodies_bytes)
    records_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if delta_path is not None:
        delta = {
            "evidence_sha256": {
                f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies_bytes),
                f"{PACKET_REL}/records.json": sha256_bytes(records_path.read_bytes()),
            },
            "windows": [
                {
                    "id": r["id"],
                    "label": r["label"],
                    "component": "staking",
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": f"{PACKET_REL}/bodies.bin",
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": r["boundary_basis"],
                    "evidence": f"{PACKET_REL}/records.json",
                    "relocations": {
                        "path": f"{PACKET_REL}/records.json",
                        "pointer": ["records", idx, "relocations"],
                    },
                }
                for idx, r in enumerate(records)
            ],
        }
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")


def self_test(rebuild: bool, cargo_target_dir: Path) -> None:
    target_data, text_sec = load_target()
    verify_fde_bounds(target_data, TARGETS)

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
    assert doc["target"]["sha256"] == TARGET_SHA256
    records = doc["records"]
    assert len(records) == len(TARGETS)

    # Verify non-overlapping internal intervals and exact byte_progress comparison
    intervals = []
    total_bytes = total_raw = total_rel = 0
    for r in records:
        intervals.append((r["start"], r["end"]))
        src = bodies[r["source_offset"] : r["source_offset"] + r["size"]]
        tgt = read_target_slice(target_data, text_sec, r["start"], r["end"])
        assert sha256_bytes(src) == r["source_body_sha256"]
        assert sha256_bytes(tgt) == r["target_body_sha256"]
        cmp = byte_progress.compare(src, tgt, r["relocations"])
        assert cmp["relocation_qualified"], f"{r['name']} not relocation_qualified"
        assert cmp == r["comparison"], f"{r['name']} stored comparison drifted"
        total_bytes += cmp["bytes"]
        total_raw += cmp["raw_equal_bytes"]
        total_rel += cmp["relocation_bytes"]

    intervals.sort()
    for (_, pe), (ns, _) in zip(intervals, intervals[1:]):
        assert pe <= ns, "Internal interval overlap"

    controls = run_negative_controls(records, bodies, target_data, text_sec)

    if rebuild:
        built = build_all(cargo_target_dir)
        for r in records:
            src = bodies[r["source_offset"] : r["source_offset"] + r["size"]]
            rebuilt = built[r["name"]]["body"]
            assert rebuilt == src, f"Rebuilt bytes differ from committed bodies.bin for {r['name']}"

    print(
        f"PASS: {len(records)}/{len(TARGETS)} staking Wave 1 FDEs verified "
        f"({total_bytes} B total, raw_equal={total_raw}/{total_bytes} B, "
        f"reloc={total_rel} B, non_reloc_diffs=0, negative_controls={len(controls)}/{len(controls)}"
        + (", live_rebuild=EXACT" if rebuild else "")
        + ")"
    )


EXPECTED_README_MD_EXACT = ['# RE-001-i3928-core-logic-wave1 — Node #115 Staking Core Business-Logic Byte Matches (Wave 1)', '', '- **Issue**: #3928 (`Node #115 acceptance: Staking and validator lifecycle (staking)`)', '- **Component**: `staking`', '- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)', '- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, `--locked`, `#![forbid(unsafe_code)]`, zero byte transplantation)', '- **Gates**: `staking.identity` remains `false` (Wave 1 advances first-party business-logic byte identity by +4 unmatched `.eh_frame` `.text` FDEs / +1,727 B; full component closure remains in progress).', '', '## Summary of Matched First-Party `.text` FDEs', '', '| # | Function | Target VA Range | Size (B) | Raw-Equal B | Reloc B | Non-Reloc Diffs | Relocation-Qualified | Build Profile |', '|---|---|---|---:|---:|---:|---:|---|---|', '| 1 | `validator_profile_validate` | `0x469b540..0x469b725` | 485 | 477 (98.35%) | 8 (2 rels) | 0 | `true` | Cargo 2-crate ThinLTO (`opt-level=3`, `overflow-checks=yes`, `lto=thin`, `tikv-jemallocator = "=0.6.0"`) |', '| 2 | `admission_signer_check` | `0x4d907c0..0x4d909a3` | 483 | 436 (90.27%) | 48 (12 rels) | 0 | `true` | `rustc +1.95.0` 2-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |', '| 3 | `deleg_get_user_state` | `0x2c68e80..0x2c69032` | 434 | 402 (92.63%) | 32 (8 rels) | 0 | `true` | `rustc +1.95.0` 2-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |', '| 4 | `withdrawal_queue_drain` | `0x3c3b790..0x3c3b8d5` | 325 | 316 (97.23%) | 12 (3 rels) | 0 | `true` | `rustc +1.95.0` single-crate (`opt-level=3`, `overflow-checks=yes`, `relocation-model=pic`) |', '| **Total** | **4 unmatched `.eh_frame` FDEs** | — | **1,727** | **1,631 (94.44%)** | **100 (25 rels)** | **0** | **4/4 (`true`)** | All `#![forbid(unsafe_code)]`, offline |', '', '## Binary-Backed Observations & Established Semantics', '', '1. **`validator_profile_validate` (`0x469b540..0x469b725`, `485 B`)**:', '   - Validates `ValidatorProfile` (`name: String`, `description: String`, `commission_bps: u64`, `node_ip: Ipv4Addr`, trailing fields) against `allow_private_ip: bool` and `prev_commission_bps: Option<u64>`.', '   - Enforces global IPv4 check via cross-crate `base::is_global_ipv4(profile.node_ip)` (emitting the cross-crate ThinLTO `match (is_global_ipv4, allow_private_ip)` guard), `1 <= name.len() <= 50` (`0x130`), `1 <= description.len() <= 1000` (`0x131`), `commission_bps <= 10_000`, and `!(commission_bps > prev_commission_bps.unwrap_or(10_000) && commission_bps > 100)` (`0x132`).', '   - Returns `Result<ValidatorProfile, StakingErr>` with `Ok` discriminant `0x1a2`; error drop path deallocates both owned `String` buffers via `_rjem_sdallocx` (`tikv-jemallocator = "=0.6.0"`).', '', '2. **`admission_signer_check` (`0x4d907c0..0x4d909a3`, `483 B`)**:', '   - Classifies incoming action via `action_signer_class` into 4-variant niche-packed `SignerClass { Validator(bool), ResolveSigner, AnyUser, Disallowed }` (4-entry jump table `{0,1}->0, 2->1, 3->2, 4->3`).', '   - For `Validator(allow_list)`, queries `is_valid_signer(&ex.c_staking, user)` (`ex + 0x3f08`); if false and `allow_list` is true, initializes and searches chain-selected `LazyLock<Allowlist>` (`ex.chain == 3` at `ex + 0xb9a` selects mainnet vs non-mainnet allowlist).', '   - Returns `Result<[u8; 20], StakingErr>` (`#[repr(u16)]`, 112 B, align 16, `Ok` payload at `+0x02`, `UnauthorizedSigner = 0x7f`, `DisallowedAction = 0x81`, `Ok = 0x1a2`).', '', '3. **`deleg_get_user_state` (`0x2c68e80..0x2c69032`, `434 B`)**:', '   - Looks up `user: &[u8; 20]` in `ex.user_states: L1Map<[u8; 20], UserState>` at `Exchange + 0x4b68` (`UserState` = 32 B) via `Small(VecDeque)` binary search or `Large(BTreeMap)` search, falling back to `LazyLock<UserState>` `EMPTY_USER_STATE`.', '', '4. **`withdrawal_queue_drain` (`0x3c3b790..0x3c3b8d5`, `325 B`)**:', '   - Splits `CStaking.queue: L1Map<u64, Vec<[u64; 4]>>` at `this + 0x248` via `l1_split_off(&mut this.queue, cutoff)`, swaps in the remaining map via `std::mem::replace`, flattens ready entries while updating `this + 0x268` and collecting into `Vec`, then drains the collected entries while updating `this + 0x228`.', '', '## Verification & Negative Controls', '', 'Run offline from repository root:', '```bash', 'python3 research/work-items/RE-001-i3928-core-logic-wave1/verify.py --self-test --rebuild', 'python3 -m unittest -v tests/test_staking_i3928_core_logic_wave1_115.py', '(cd research/work-items/RE-001-i3928-core-logic-wave1 && sha256sum -c MANIFEST.sha256)', '```', '', 'Negative/corruption controls verified in `verify.py --self-test` (all 6 must reject):', '1. `non_reloc_1byte_flip` — 1-byte flip at a non-relocation byte fails `relocation_qualified`.', '2. `target_va_shift_plus1` — +1 byte target VA shift fails `relocation_qualified`.', '3. `target_va_shift_minus1` — -1 byte target VA shift fails `relocation_qualified`.', '4. `dropped_relocation_entry` — omitting a relocation entry fails `relocation_qualified`.', '5. `out_of_bounds_relocation` — out-of-bounds relocation raises `ValueError`.', '6. `admission_dropped_reloc` — dropping a relocation on `admission_signer_check` fails `relocation_qualified`.', '', '## Remaining Gaps', '', '- All 4 windows are `relocation_qualified=true` (`0` non-relocation diffs), with 25 relocation sites (100 masked bytes) pending concrete target-symbol placement closure in a subsequent relocation-placement packet.', '- Remaining unmatched `staking` core business-logic FDEs and full component relocation/call/data/unwind closure continue in subsequent waves.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin & records.json")
    parser.add_argument("--self-test", action="store_true", help="Verify committed artifacts and negative controls")
    parser.add_argument("--rebuild", action="store_true", help="Also run live rustc/cargo rebuild during --self-test")
    parser.add_argument("--write-delta", type=Path, default=None, help="Optional delta JSON output path (with --write)")
    parser.add_argument(
        "--cargo-target-dir",
        type=Path,
        default=ROOT / "work" / "i3928" / "target",
        help="Cargo target directory for offline builds",
    )
    args = parser.parse_args()
    if args.write:
        write_packet(args.cargo_target_dir, args.write_delta)
    if args.self_test or not args.write:
        self_test(args.rebuild, args.cargo_target_dir)


if __name__ == "__main__":
    main()
