#!/usr/bin/env python3
"""Verify #115 action-dispatch 3-copy agent_send_asset handler bodies."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_PATH = ROOT / "research/byte-windows/fp-action-dispatch-agent-send-asset.json"
MANIFEST_PATH = HERE / "MANIFEST.sha256"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"
CRATE_MANIFEST = HERE / "crate/Cargo.toml"

KIND_MAP = {
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
}

WINDOWS = [
    {
        "id": "node115-action-dispatch-agent-send-asset-central-2c33240",
        "label": "action-dispatch central agent_send_asset handler",
        "variant": "standard",
        "start": 0x2C33240,
        "end": 0x2C3368E,
        "expected_targets": {
            125: 0x2C36330,
            315: 0x64DF508,
            479: 0x4717440,
            493: 0x3ED25B0,
            735: 0x4717440,
            758: 0x3ED25B0,
            965: 0x64DF508,
            996: 0x2C343B0,
            1024: 0x6493B30,
            1039: 0x64DF620,
            1092: 0x63F0A50,
            1098: 0x64DF4C0,
        },
    },
    {
        "id": "node115-action-dispatch-agent-send-asset-timed-5576c90",
        "label": "action-dispatch timed agent_send_asset handler",
        "variant": "standard",
        "start": 0x5576C90,
        "end": 0x55770DE,
        "expected_targets": {
            125: 0x557CFA0,
            315: 0x64DF508,
            479: 0x4717440,
            493: 0x3ED25B0,
            735: 0x4717440,
            758: 0x3ED25B0,
            965: 0x64DF508,
            996: 0x557AC40,
            1024: 0x6493B30,
            1039: 0x64DF620,
            1092: 0x63F0A50,
            1098: 0x64DF4C0,
        },
    },
    {
        "id": "node115-action-dispatch-agent-send-asset-recording-5576840",
        "label": "action-dispatch recording agent_send_asset handler",
        "variant": "recording",
        "start": 0x5576840,
        "end": 0x5576C8E,
        "expected_targets": {
            125: 0x557D3E0,
            315: 0x64DF508,
            479: 0x4717440,
            493: 0x3ED25B0,
            735: 0x4717440,
            758: 0x3ED25B0,
            965: 0x64DF508,
            996: 0x55788E0,
            1024: 0x6493B30,
            1039: 0x64DF620,
            1092: 0x63F0A50,
            1098: 0x64DF4C0,
        },
    },
]

RELOC_ROLES = {
    125: "validate_send_asset",
    315: "memcpy@GOTPCREL",
    479: "IndexMap::hash",
    493: "IndexMapCore::get_index_of",
    735: "IndexMap::hash",
    758: "IndexMapCore::get_index_of",
    965: "memcpy@GOTPCREL",
    996: "execute_send_asset",
    1024: "panic_location(indexmap/src/map.rs:762:26)",
    1039: "core::panicking::panic_bounds_check@GOTPCREL",
    1092: "_Unwind_Resume@plt",
    1098: "core::panicking::panic_in_cleanup@GOTPCREL",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_load_segments(elf_path: Path) -> list[tuple[int, int, int]]:
    out = subprocess.check_output(["readelf", "-lW", str(elf_path)], text=True)
    segs = []
    for line in out.splitlines():
        if line.strip().startswith("LOAD"):
            parts = line.split()
            segs.append((int(parts[2], 16), int(parts[1], 16), int(parts[4], 16)))
    return segs


def vaddr_to_off(segs: list[tuple[int, int, int]], va: int) -> int:
    for vaddr, off, filesz in segs:
        if vaddr <= va < vaddr + filesz:
            return off + (va - vaddr)
    raise ValueError(f"Virtual address {hex(va)} not in PT_LOAD")


def read_elf_slice(elf_bytes: bytes, segs: list[tuple[int, int, int]], start: int, end: int) -> bytes:
    off = vaddr_to_off(segs, start)
    return elf_bytes[off : off + (end - start)]


def extract_fde_ops(elf_path: Path, start: int, end: int) -> list[str]:
    out = subprocess.check_output(["readelf", "--debug-dump=frames", str(elf_path)], text=True)
    lines = out.splitlines()
    needle = f"pc={start:016x}..{end:016x}"
    ops: list[str] = []
    capturing = False
    for line in lines:
        if not capturing:
            if needle in line and "FDE " in line:
                capturing = True
            continue
        s = line.strip()
        if not s:
            break
        if s.startswith("Augmentation data:"):
            continue
        if s.startswith("DW_CFA_nop"):
            continue
        if s.startswith("DW_CFA_advance_loc"):
            # normalize absolute PC suffix to relative delta
            ops.append(s.split(" to ")[0])
        else:
            ops.append(s)
    if not capturing:
        raise ValueError(f"FDE {needle} not found in {elf_path}")
    return ops


def extract_obj_fde_ops(obj_path: Path, sec_name: str, expected_len: int) -> list[str]:
    out = subprocess.check_output(["readelf", "--debug-dump=frames", str(obj_path)], text=True)
    # Match FDE with exact pc range 0000000000000000..<len> whose relocation targets sec_name
    rels = subprocess.check_output(["readelf", "-rW", str(obj_path)], text=True)
    eh_fde_offsets: set[int] = set()
    in_eh = False
    for line in rels.splitlines():
        if line.startswith("Relocation section "):
            in_eh = ".rela.eh_frame" in line
        elif in_eh and sec_name in line:
            eh_fde_offsets.add(int(line.split()[0], 16))
    if not eh_fde_offsets:
        raise ValueError(f"No .rela.eh_frame entry for {sec_name} in {obj_path}")
    # FDE pc_begin is at FDE_start + 8
    fde_starts = {off - 8 for off in eh_fde_offsets}
    lines = out.splitlines()
    ops: list[str] = []
    capturing = False
    for line in lines:
        if not capturing:
            if "FDE " in line and f"0000000000000000..{expected_len:016x}" in line:
                fde_off = int(line.split()[0], 16)
                if fde_off in fde_starts:
                    capturing = True
            continue
        s = line.strip()
        if not s:
            break
        if s.startswith("Augmentation data:") or s.startswith("DW_CFA_nop"):
            continue
        if s.startswith("DW_CFA_advance_loc"):
            ops.append(s.split(" to ")[0])
        else:
            ops.append(s)
    if not capturing:
        raise ValueError(f"Matching FDE for {sec_name} not found in {obj_path}")
    return ops


def resolve_relative_addend(elf_bytes: bytes, target_va: int) -> int:
    # Fast ELF64 .rela.dyn lookup for R_X86_64_RELATIVE (type 8)
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", elf_bytes, 58)
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_type, _, _, sh_off, sh_size = struct.unpack_from("<IQQQQ", elf_bytes, sh + 4)
        if sh_type == 4:  # SHT_RELA
            for pos in range(sh_off, sh_off + sh_size, 24):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", elf_bytes, pos)
                if r_off == target_va and (r_info & 0xFFFFFFFF) == 8:
                    return r_addend
    raise ValueError(f"No R_X86_64_RELATIVE entry for {hex(target_va)}")


def check_panic_location(elf_bytes: bytes, segs: list[tuple[int, int, int]], loc_va: int) -> dict:
    off = vaddr_to_off(segs, loc_va)
    ptr, length, line, col = struct.unpack_from("<QQII", elf_bytes, off)
    if ptr == 0:
        ptr = resolve_relative_addend(elf_bytes, loc_va)
    file_off = vaddr_to_off(segs, ptr)
    path_str = elf_bytes[file_off : file_off + length].decode("utf-8")
    assert path_str.endswith("indexmap/src/map.rs") and line == 762 and col == 26, (
        f"Unexpected panic location at {hex(loc_va)}: {path_str}:{line}:{col}"
    )
    return {"va": hex(loc_va), "file": path_str, "line": line, "col": col}


def build_variant(target_dir: Path, features: list[str]) -> tuple[bytes, list[dict], list[str], str]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    cmd = [
        "cargo",
        "+1.95.0",
        "build",
        "--offline",
        "--locked",
        "--release",
        "--manifest-path",
        str(CRATE_MANIFEST),
    ]
    if features:
        cmd.extend(["--features", ",".join(features)])
    subprocess.check_call(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    deps_dir = target_dir / "release/deps"
    for o_str in sorted(glob.glob(str(deps_dir / "node115_dispatch_agent_send_asset*.o"))):
        if o_str.endswith(".rcgu.o.rcgu.o"):
            continue
        obj_path = Path(o_str)
        syms = subprocess.check_output(["readelf", "-sW", str(obj_path)], text=True)
        sec_idx = None
        sym_name = None
        for line in syms.splitlines():
            if "16agent_send_asset" in line and "FUNC" in line and "UND" not in line:
                parts = line.split()
                sec_idx = int(parts[6])
                sym_name = parts[7]
                break
        if sec_idx is None:
            continue
        secs = subprocess.check_output(["readelf", "-SW", str(obj_path)], text=True)
        sec_name = None
        sec_off = sec_sz = 0
        for line in secs.splitlines():
            if f"[{sec_idx:2d}]" in line or f"[ {sec_idx}]" in line or f"[{sec_idx}]" in line:
                parts = line.split("]")[1].split()
                sec_name = parts[0]
                sec_off = int(parts[3], 16)
                sec_sz = int(parts[4], 16)
                break
        assert sec_name is not None
        body = obj_path.read_bytes()[sec_off : sec_off + sec_sz]
        rels_out = subprocess.check_output(["readelf", "-rW", str(obj_path)], text=True)
        rels = []
        in_sec = False
        for line in rels_out.splitlines():
            if line.startswith("Relocation section "):
                in_sec = f".rela{sec_name}" in line
            elif in_sec and line.strip() and not line.strip().startswith("Offset"):
                parts = line.split()
                roff = int(parts[0], 16)
                rtype = parts[2]
                addend = int(parts[-1], 16) if parts[-2] == "+" else -int(parts[-1], 16)
                rels.append({
                    "offset": roff,
                    "width": 4,
                    "type": KIND_MAP[rtype],
                    "type_name": rtype,
                    "addend": addend,
                    "symbol": parts[4],
                    "role": RELOC_ROLES.get(roff, "unknown"),
                })
        cfi_ops = extract_obj_fde_ops(obj_path, sec_name, sec_sz)
        return body, rels, cfi_ops, sym_name
    raise RuntimeError(f"agent_send_asset not found in {deps_dir}")


def verify_records(rebuild: bool = False, record: bool = False) -> dict:
    elf_bytes = TARGET_ELF.read_bytes()
    actual_sha = sha256_bytes(elf_bytes)
    assert actual_sha == TARGET_SHA256, f"Target SHA mismatch: {actual_sha}"
    segs = parse_load_segments(TARGET_ELF)
    panic_loc = check_panic_location(elf_bytes, segs, 0x6493B30)

    if record or rebuild:
        with tempfile.TemporaryDirectory(prefix="asa_verify_") as tmp:
            td = Path(tmp)
            std1, rels_std1, cfi_std1, sym_std = build_variant(td / "std1", [])
            std2, rels_std2, cfi_std2, _ = build_variant(td / "std2", [])
            assert std1 == std2 and rels_std1 == rels_std2 and cfi_std1 == cfi_std2, (
                "Standard build not reproducible across two clean directories"
            )
            rec1, rels_rec1, cfi_rec1, sym_rec = build_variant(td / "rec1", ["recording"])
            rec2, rels_rec2, cfi_rec2, _ = build_variant(td / "rec2", ["recording"])
            assert rec1 == rec2 and rels_rec1 == rels_rec2 and cfi_rec1 == cfi_rec2, (
                "Recording build not reproducible across two clean directories"
            )
            # Negative control builds
            wrong_off_body, wrong_off_rels, _, _ = build_variant(td / "neg_off", ["wrong_offset"])
            inv_eq_body, inv_eq_rels, _, _ = build_variant(td / "neg_inv", ["inverted_eq"])

            # Verify negative controls are rejected against central 0x2c33240
            central_tgt = read_elf_slice(elf_bytes, segs, 0x2C33240, 0x2C3368E)
            cmp_wrong_off = byte_progress.compare(wrong_off_body, central_tgt, wrong_off_rels)
            assert not cmp_wrong_off["relocation_qualified"], "wrong_offset control unexpectedly passed"
            cmp_inv_eq = byte_progress.compare(inv_eq_body, central_tgt, inv_eq_rels)
            assert not cmp_inv_eq["relocation_qualified"], "inverted_eq control unexpectedly passed"

            bodies_blob = std1 + rec1
            if record:
                BODIES_PATH.write_bytes(bodies_blob)
                rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
                cargo_ver = subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip()
                variant_meta = {
                    "standard": {
                        "offset": 0,
                        "length": len(std1),
                        "body_sha256": sha256_bytes(std1),
                        "symbol": sym_std,
                        "cfi_ops": cfi_std1,
                        "relocations": rels_std1,
                    },
                    "recording": {
                        "offset": len(std1),
                        "length": len(rec1),
                        "body_sha256": sha256_bytes(rec1),
                        "symbol": sym_rec,
                        "cfi_ops": cfi_rec1,
                        "relocations": rels_rec1,
                    },
                }
                win_records = []
                for w in WINDOWS:
                    v = variant_meta[w["variant"]]
                    src_body = std1 if w["variant"] == "standard" else rec1
                    tgt_body = read_elf_slice(elf_bytes, segs, w["start"], w["end"])
                    tgt_cfi = extract_fde_ops(TARGET_ELF, w["start"], w["end"])
                    assert tgt_cfi == v["cfi_ops"], f"CFI mismatch for {w['id']}"
                    cmp_res = byte_progress.compare(src_body, tgt_body, v["relocations"])
                    assert cmp_res["relocation_qualified"] and not cmp_res["non_relocation_difference_offsets"]
                    resolved = []
                    for r in v["relocations"]:
                        ro = r["offset"]
                        disp = struct.unpack_from("<i", tgt_body, ro)[0]
                        tva = w["start"] + ro + 4 + disp
                        assert tva == w["expected_targets"][ro], (
                            f"Reloc target mismatch at +{ro} in {w['id']}: {hex(tva)} != {hex(w['expected_targets'][ro])}"
                        )
                        resolved.append({**r, "target_va": hex(tva)})
                    win_records.append({
                        "id": w["id"],
                        "label": w["label"],
                        "variant": w["variant"],
                        "start": w["start"],
                        "end": w["end"],
                        "length": w["end"] - w["start"],
                        "source_offset": v["offset"],
                        "source_body_sha256": v["body_sha256"],
                        "target_body_sha256": sha256_bytes(tgt_body),
                        "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                        "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                        "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                        "relocation_bytes": cmp_res["relocation_bytes"],
                        "relocation_qualified": cmp_res["relocation_qualified"],
                        "cfi_ops_count": len(tgt_cfi),
                        "relocations": resolved,
                    })
                rec_doc = {
                    "target": "node115",
                    "target_sha256": TARGET_SHA256,
                    "rustc": rustc_ver,
                    "cargo": cargo_ver,
                    "bodies_sha256": sha256_bytes(bodies_blob),
                    "panic_location": panic_loc,
                    "variants": variant_meta,
                    "windows": win_records,
                    "negative_build_controls": {
                        "wrong_offset_non_rel_diffs": len(cmp_wrong_off["non_relocation_difference_offsets"]),
                        "inverted_eq_non_rel_diffs": len(cmp_inv_eq["non_relocation_difference_offsets"]),
                    },
                }
                RECORDS_PATH.write_text(json.dumps(rec_doc, indent=2) + "\n")
            else:
                assert BODIES_PATH.read_bytes() == bodies_blob, "Rebuilt bodies.bin differs from recorded bodies.bin"

    # Offline verification of stored bodies.bin + records.json against #115
    rec_doc = json.loads(RECORDS_PATH.read_text())
    bodies_blob = BODIES_PATH.read_bytes()
    assert rec_doc["target_sha256"] == TARGET_SHA256
    assert sha256_bytes(bodies_blob) == rec_doc["bodies_sha256"]

    total_bytes = 0
    total_raw = 0
    total_non_rel = 0
    total_relocs = 0
    bit_controls = 0
    reloc_drop_controls = 0
    swap_controls = 0

    for w_spec, w_rec in zip(WINDOWS, rec_doc["windows"], strict=True):  # a truncated/extra records window must not be silently skipped
        assert w_rec["id"] == w_spec["id"]
        assert w_rec["start"] == w_spec["start"] and w_rec["end"] == w_spec["end"]
        src = bodies_blob[w_rec["source_offset"] : w_rec["source_offset"] + w_rec["length"]]
        assert sha256_bytes(src) == w_rec["source_body_sha256"]
        tgt = read_elf_slice(elf_bytes, segs, w_spec["start"], w_spec["end"])
        assert sha256_bytes(tgt) == w_rec["target_body_sha256"]
        rels = w_rec["relocations"]
        cmp_res = byte_progress.compare(src, tgt, rels)
        assert cmp_res["relocation_qualified"]
        assert cmp_res["non_relocation_difference_offsets"] == []
        assert cmp_res["equal_non_relocation_bytes"] == cmp_res["non_relocation_bytes"]

        # Verify CFI exact match
        tgt_cfi = extract_fde_ops(TARGET_ELF, w_spec["start"], w_spec["end"])
        assert tgt_cfi == rec_doc["variants"][w_spec["variant"]]["cfi_ops"]

        # Verify every relocation destination
        for r in rels:
            ro = r["offset"]
            disp = struct.unpack_from("<i", tgt, ro)[0]
            tva = w_spec["start"] + ro + 4 + disp
            assert tva == w_spec["expected_targets"][ro]
            assert hex(tva) == r["target_va"]

        # Negative control 1: flip every non-relocation byte
        rel_mask = set()
        for r in rels:
            rel_mask.update(range(r["offset"], r["offset"] + r["width"]))
        for pos in range(len(src)):
            if pos in rel_mask:
                continue
            mut = bytearray(src)
            mut[pos] ^= 1
            mres = byte_progress.compare(bytes(mut), tgt, rels)
            assert not mres["relocation_qualified"], f"Bit flip at +{pos} not rejected"
            bit_controls += 1

        # Negative control 2: drop each relocation individually
        for idx in range(len(rels)):
            sub_rels = rels[:idx] + rels[idx + 1 :]
            mres = byte_progress.compare(src, tgt, sub_rels)
            assert not mres["relocation_qualified"], f"Dropped reloc {idx} not rejected"
            reloc_drop_controls += 1

        # Negative control 3: cross-variant swap (standard vs recording must fail!)
        other_variant = "recording" if w_spec["variant"] == "standard" else "standard"
        ov = rec_doc["variants"][other_variant]
        other_src = bodies_blob[ov["offset"] : ov["offset"] + ov["length"]]
        sres = byte_progress.compare(other_src, tgt, ov["relocations"])
        assert not sres["relocation_qualified"], f"Cross-variant swap unexpectedly passed on {w_spec['id']}"
        swap_controls += 1

        total_bytes += cmp_res["bytes"]
        total_raw += cmp_res["raw_equal_bytes"]
        total_non_rel += cmp_res["equal_non_relocation_bytes"]
        total_relocs += len(rels)

    summary = {
        "windows": len(WINDOWS),
        "bytes": total_bytes,
        "raw_equal": total_raw,
        "non_rel": total_non_rel,
        "relocs": total_relocs,
        "bit_controls": bit_controls,
        "reloc_drop_controls": reloc_drop_controls,
        "swap_controls": swap_controls,
        "bodies_sha256": rec_doc["bodies_sha256"],
    }
    print(
        f"VERIFIED RE-010-node115-dispatch-agent-send-asset: "
        f"{summary['windows']} windows, {summary['bytes']} B, "
        f"raw_equal={summary['raw_equal']}/{summary['bytes']}, "
        f"non_rel={summary['non_rel']}/{summary['non_rel']}, "
        f"relocs={summary['relocs']}/{summary['relocs']}, "
        f"bit_controls={summary['bit_controls']}/{summary['bit_controls']}, "
        f"reloc_drop_controls={summary['reloc_drop_controls']}/{summary['reloc_drop_controls']}, "
        f"swap_controls={summary['swap_controls']}/{summary['swap_controls']}, "
        f"bodies_sha256={summary['bodies_sha256'][:12]}..."
    )
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="Rebuild twice from source and verify against bodies.bin and #115")
    ap.add_argument("--record", action="store_true", help="Rebuild from source and write bodies.bin and records.json")
    args = ap.parse_args()
    verify_records(rebuild=args.rebuild, record=args.record)


if __name__ == "__main__":
    main()
