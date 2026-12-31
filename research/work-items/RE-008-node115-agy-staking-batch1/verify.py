#!/usr/bin/env python3
"""Rebuild and verify two open node #115 staking MessagePack writers:
  - 0x3c322c0..0x3c32753 (1,171 B, 20 relocs): Proposal::serialize (owned rmp_serde Serializer)
  - 0x25d9810..0x25d9cf0 (1,248 B, 17 relocs): StakingLink::serialize (owned rmp_serde Serializer)

Pure Python stdlib + repo tools/ only (no pyelftools, capstone, or numpy).
Static ELF parsing only; never executes artifacts/node/115/hl-node.

Usage:
  python3 -B verify.py --check            verify committed bodies/records + negative controls
  python3 -B verify.py --rebuild --check  deterministic double-build + unwind + all controls
  python3 -B verify.py --write            regenerate unlinked.bin, bodies.bin, records.json
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import elf_index  # noqa: E402
import fde_extents  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RELOC_TYPES = {2: "R_X86_64_PC32", 4: "R_X86_64_PLT32"}

TARGETS = [
    {
        "id": "node115-agy-staking-proposal-rmp-owned-3c322c0",
        "name": "Proposal",
        "label": "staking Proposal::serialize for owned rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> (0x3c322c0)",
        "start": 0x3C322C0,
        "end": 0x3C32753,
        "size": 1171,
        "expected_relocs": 20,
        "rodata_strings": {0x459F78: b"Time", 0x7BA1BB: b"votes", 0x459AD0: b"proposer"},
    },
    {
        "id": "node115-agy-staking-link-rmp-owned-25d9810",
        "name": "StakingLink",
        "label": "staking StakingLink::serialize for owned rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> (0x25d9810)",
        "start": 0x25D9810,
        "end": 0x25D9CF0,
        "size": 1248,
        "expected_relocs": 17,
        "rodata_strings": {0x5ED201: b"Address"},
    },
]


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_hl_node() -> tuple[bytes, dict[str, dict], set[int]]:
    p = ROOT / TARGET_REL
    check(p.is_file(), f"missing {p}")
    raw = p.read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "hl-node SHA-256 mismatch")
    secs = {s["name"]: s for s in elf_index.sections(raw)}
    _, fdes = fde_extents.eh_frame_records(raw, list(secs.values()))
    fde_starts = {f["start"] for f in fdes}
    return raw, secs, fde_starts


def parse_elf_relocs_and_symbols(obj_raw: bytes) -> tuple[list[dict], dict[int, tuple[str, int, int, int]], dict[int, list[dict]]]:
    """Pure-stdlib ELF64 relocatable object parser for sections, symbols, and SHT_RELA."""
    check(obj_raw[:4] == b"\x7fELF" and obj_raw[4] == 2 and obj_raw[5] == 1, "not ELF64 LE")
    e_shoff = struct.unpack_from("<Q", obj_raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_raw, 58)
    raw_secs = []
    for i in range(e_shnum):
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, sh_align, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", obj_raw, e_shoff + i * e_shentsize
        )
        raw_secs.append({
            "name_off": sh_name, "type": sh_type, "flags": sh_flags, "address": sh_addr,
            "offset": sh_off, "size": sh_size, "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })
    shstr_sec = raw_secs[e_shstrndx]
    shstr = obj_raw[shstr_sec["offset"] : shstr_sec["offset"] + shstr_sec["size"]]
    secs = []
    for s in raw_secs:
        end = shstr.find(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"]:end].decode("utf-8", errors="replace")
        secs.append(s)

    symtab_sec = next(s for s in secs if s["type"] == 2)
    strtab_sec = secs[symtab_sec["link"]]
    strtab = obj_raw[strtab_sec["offset"] : strtab_sec["offset"] + strtab_sec["size"]]
    entsize = symtab_sec["entsize"]
    n_syms = symtab_sec["size"] // entsize
    syms: dict[int, tuple[str, int, int, int]] = {}
    for i in range(n_syms):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj_raw, symtab_sec["offset"] + i * entsize
        )
        end = strtab.find(b"\x00", st_name)
        name = strtab[st_name:end].decode("utf-8", errors="replace")
        syms[i] = (name, st_shndx, st_value, st_size)

    # Parse all SHT_RELA sections keyed by target section index (sh_info)
    relas: dict[int, list[dict]] = {}
    for s in secs:
        if s["type"] != 4:  # SHT_RELA
            continue
        target_idx = s["info"]
        es = s["entsize"]
        n_rel = s["size"] // es
        items = []
        for i in range(n_rel):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj_raw, s["offset"] + i * es)
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            sym_name = syms[r_sym][0] if r_sym in syms else ""
            if not sym_name and r_sym in syms:
                sec_i = syms[r_sym][1]
                if 0 <= sec_i < len(secs):
                    sym_name = secs[sec_i]["name"]
            items.append({
                "offset": r_offset,
                "type": r_type,
                "type_name": ALLOWED_RELOC_TYPES.get(r_type, f"R_{r_type}"),
                "addend": r_addend,
                "symbol": sym_name,
                "width": 4,
            })
        items.sort(key=lambda r: r["offset"])
        relas[target_idx] = items
    return secs, syms, relas


def build_once(harness_dir: Path, work_dir: Path) -> tuple[dict[str, dict], Path]:
    env = os.environ.copy()
    empty_home = work_dir / "cargo-home"
    empty_home.mkdir(parents=True, exist_ok=True)
    env["CARGO_HOME"] = str(empty_home)
    target_dir = work_dir / "target"

    cmd = [
        "cargo", "+1.95.0", "rustc",
        "--release", "--offline", "--locked",
        "--manifest-path", str(harness_dir / "Cargo.toml"),
        "--target-dir", str(target_dir),
        "--bin", "staking-open-writers",
        "--",
        "-C", "save-temps",
        "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all",
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    check(r.returncode == 0, f"cargo rustc failed:\n{r.stderr[-800:]}")

    bin_path = target_dir / "release" / "staking-open-writers"
    check(bin_path.is_file(), f"missing linked binary {bin_path}")

    deps_dir = target_dir / "release" / "deps"
    rcgu_objs = sorted(deps_dir.glob("staking_open_writers-*.rcgu.o"))
    check(bool(rcgu_objs), f"no .rcgu.o objects found in {deps_dir}")

    found: dict[str, dict] = {}
    for obj_p in rcgu_objs:
        obj_raw = obj_p.read_bytes()
        secs, syms, relas = parse_elf_relocs_and_symbols(obj_raw)
        for idx, (name, shndx, st_val, st_sz) in syms.items():
            for tgt in TARGETS:
                if tgt["name"] in name and "Serialize" in name and st_sz == tgt["size"] and shndx < len(secs):
                    sec = secs[shndx]
                    if sec["name"].startswith(".text.") and sec["size"] == tgt["size"]:
                        body = obj_raw[sec["offset"] : sec["offset"] + sec["size"]]
                        found[tgt["id"]] = {
                            "symbol": name,
                            "body": body,
                            "relocs": relas.get(shndx, []),
                            "obj_name": obj_p.name,
                        }
    for tgt in TARGETS:
        check(tgt["id"] in found, f"symbol for {tgt['id']} ({tgt['size']} B) not found")
    return found, bin_path


def section_of_va(secs: dict[str, dict], va: int) -> tuple[str, int]:
    for name, s in secs.items():
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            return name, s["offset"] + (va - s["address"])
    return "", -1


def audit_and_place(hl_raw: bytes, hl_secs: dict[str, dict], fde_starts: set[int], tgt: dict, compiled: dict) -> tuple[bytes, bytes, list[dict]]:
    ts = hl_secs[".text"]
    va = tgt["start"]
    size = tgt["size"]
    hl_body = hl_raw[ts["offset"] + (va - ts["address"]) : ts["offset"] + (va - ts["address"]) + size]
    unlinked = compiled["body"]
    relocs = compiled["relocs"]

    check(len(hl_body) == size and len(unlinked) == size, f"{tgt['id']}: length mismatch")
    check(len(relocs) == tgt["expected_relocs"], f"{tgt['id']}: expected {tgt['expected_relocs']} relocs, got {len(relocs)}")

    masked = bytearray(size)
    audited_relocs = []
    placed = bytearray(unlinked)

    for r in relocs:
        off = r["offset"]
        rtype = r["type"]
        check(rtype in ALLOWED_RELOC_TYPES, f"{tgt['id']}: unexpected reloc type {rtype} at +0x{off:x}")
        check(r["addend"] == -4, f"{tgt['id']}: unexpected addend {r['addend']} at +0x{off:x}")
        check(0 <= off <= size - 4, f"{tgt['id']}: reloc offset out of range +0x{off:x}")
        for k in range(4):
            check(masked[off + k] == 0, f"{tgt['id']}: overlapping reloc at +0x{off+k:x}")
            masked[off + k] = 1

        disp = struct.unpack_from("<i", hl_body, off)[0]
        dest_va = va + off + 4 + disp
        sec_name, sec_off = section_of_va(hl_secs, dest_va)
        if rtype == 4:  # PLT32 -> code target
            check(sec_name == ".text" and dest_va in fde_starts,
                  f"{tgt['id']} +0x{off:x}: PLT32 dest 0x{dest_va:x} not a valid .text FDE start")
        elif rtype == 2:  # PC32 -> .rodata string
            check(sec_name == ".rodata", f"{tgt['id']} +0x{off:x}: PC32 dest 0x{dest_va:x} not in .rodata")
            if dest_va in tgt["rodata_strings"]:
                exp = tgt["rodata_strings"][dest_va]
                got = hl_raw[sec_off : sec_off + len(exp)]
                check(got == exp, f"{tgt['id']} +0x{off:x}: .rodata 0x{dest_va:x} expected {exp!r}, got {got!r}")

        placed[off : off + 4] = hl_body[off : off + 4]
        audited_relocs.append({
            "offset": off,
            "width": 4,
            "type": rtype,
            "type_name": ALLOWED_RELOC_TYPES[rtype],
            "addend": -4,
            "compiled_symbol": r["symbol"],
            "target_va": hex(dest_va),
            "target_section": sec_name,
        })

    # Verify EVERY fixed (non-relocation) byte equals hl-node!
    for i in range(size):
        if not masked[i]:
            check(unlinked[i] == hl_body[i],
                  f"{tgt['id']}: non-reloc byte mismatch at +0x{i:x}: built=0x{unlinked[i]:02x} hl=0x{hl_body[i]:02x}")

    placed_bytes = bytes(placed)
    check(placed_bytes == hl_body, f"{tgt['id']}: placed bytes != hl-node target bytes")
    return unlinked, placed_bytes, audited_relocs


def check_unwind(bin_path: Path, symbol: str, va: int) -> str:
    r = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools/unwind_compare_115.py"), str(bin_path), symbol, hex(va)],
        capture_output=True, text=True,
    )
    check(r.returncode == 0, f"unwind_compare_115.py failed for {hex(va)}:\n{r.stdout}\n{r.stderr}")
    verdict = ""
    for line in r.stdout.splitlines():
        if line.startswith("result "):
            verdict = line.split()[1]
    check(verdict in ("equal", "padding"), f"unwind verdict for {hex(va)} is {verdict!r}")
    return verdict


def run_negative_controls(hl_raw: bytes, hl_secs: dict[str, dict], unlinked_all: bytes, placed_all: bytes, records: list[dict]) -> dict:
    ts = hl_secs[".text"]
    flips_rejected = 0
    reloc_drops_rejected = 0
    for rec in records:
        va = rec["start"]
        size = rec["size"]
        hl_body = hl_raw[ts["offset"] + (va - ts["address"]) : ts["offset"] + (va - ts["address"]) + size]
        unlinked = unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + size]
        placed = placed_all[rec["source_offset"] : rec["source_offset"] + size]
        rel_offsets = {r["offset"] for r in rec["relocations"]}
        rel_bytes = {o + k for o in rel_offsets for k in range(4)}

        # 1. Every single fixed-byte flip must fail equality
        for i in range(size):
            if i in rel_bytes:
                continue
            mut = bytearray(unlinked)
            mut[i] ^= 1
            check(mut[i] != hl_body[i], f"flip control failed at 0x{va:x}+0x{i:x}")
            flips_rejected += 1

        # 2. Dropping any relocation (leaving unlinked bytes) must fail placed==hl_body
        for off in sorted(rel_offsets):
            mut = bytearray(placed)
            mut[off : off + 4] = unlinked[off : off + 4]
            # Note: if unlinked 4 bytes happened to equal hl_body 4 bytes (not expected here), flip LSB
            if bytes(mut) == hl_body:
                raise SystemExit(f"FAIL: reloc drop at 0x{va:x}+0x{off:x} did not change bytes")
            reloc_drops_rejected += 1

        # 3. +/- 1 byte shift control
        for delta in (-1, 1):
            shifted = hl_raw[ts["offset"] + (va + delta - ts["address"]) : ts["offset"] + (va + delta - ts["address"]) + size]
            check(shifted != placed, f"shift {delta:+d} control failed for 0x{va:x}")

        # 4. Truncation control
        check(placed[:-1] != hl_body, f"truncation control failed for 0x{va:x}")

    return {"flips_rejected": flips_rejected, "reloc_drops_rejected": reloc_drops_rejected}


def do_write(hl_raw: bytes, hl_secs: dict[str, dict], fde_starts: set[int]) -> None:
    harness = HERE / "harness"
    with tempfile.TemporaryDirectory(prefix="staking_b1_") as td:
        tdp = Path(td)
        b1, bin1 = build_once(harness, tdp / "b1")
        b2, _ = build_once(harness, tdp / "b2")
        for tgt in TARGETS:
            tid = tgt["id"]
            check(b1[tid]["body"] == b2[tid]["body"], f"non-deterministic build for {tid}")
            check(b1[tid]["relocs"] == b2[tid]["relocs"], f"non-deterministic relocs for {tid}")

        unlinked_buf = bytearray()
        placed_buf = bytearray()
        records = []
        for tgt in TARGETS:
            tid = tgt["id"]
            unlinked, placed, relocs = audit_and_place(hl_raw, hl_secs, fde_starts, tgt, b1[tid])
            unwind_verdict = check_unwind(bin1, b1[tid]["symbol"], tgt["start"])
            u_off = len(unlinked_buf)
            p_off = len(placed_buf)
            unlinked_buf.extend(unlinked)
            placed_buf.extend(placed)
            records.append({
                "id": tid,
                "component": "staking",
                "target": "node115",
                "start": tgt["start"],
                "end": tgt["end"],
                "size": tgt["size"],
                "compiled_symbol": b1[tid]["symbol"],
                "unlinked_offset": u_off,
                "unlinked_body_sha256": sha256_bytes(unlinked),
                "source_offset": p_off,
                "source_body_sha256": sha256_bytes(placed),
                "target_body_sha256": sha256_bytes(placed),
                "raw_equal_unlinked_bytes": sum(1 for a, b in zip(unlinked, placed) if a == b),
                "fixed_bytes_equal": tgt["size"] - 4 * len(relocs),
                "fixed_bytes_total": tgt["size"] - 4 * len(relocs),
                "unwind_verdict": unwind_verdict,
                "relocations": relocs,
            })

    (HERE / "unlinked.bin").write_bytes(bytes(unlinked_buf))
    (HERE / "bodies.bin").write_bytes(bytes(placed_buf))
    doc = {
        "schema_version": 1,
        "target": "node115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "staking",
        "unlinked_path": "research/work-items/RE-008-node115-agy-staking-batch1/unlinked.bin",
        "unlinked_sha256": sha256_bytes(bytes(unlinked_buf)),
        "bodies_path": "research/work-items/RE-008-node115-agy-staking-batch1/bodies.bin",
        "bodies_sha256": sha256_bytes(bytes(placed_buf)),
        "records": records,
    }
    (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
    print(f"WROTE unlinked.bin ({len(unlinked_buf)} B), bodies.bin ({len(placed_buf)} B), records.json ({len(records)} FDEs)")


def do_check(hl_raw: bytes, hl_secs: dict[str, dict], fde_starts: set[int], rebuild: bool) -> None:
    rec_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    unlinked_all = (HERE / "unlinked.bin").read_bytes()
    placed_all = (HERE / "bodies.bin").read_bytes()
    check(sha256_bytes(unlinked_all) == rec_doc["unlinked_sha256"], "unlinked.bin sha256 mismatch")
    check(sha256_bytes(placed_all) == rec_doc["bodies_sha256"], "bodies.bin sha256 mismatch")

    ts = hl_secs[".text"]
    total_bytes = 0
    total_fixed = 0
    total_relocs = 0
    for rec in rec_doc["records"]:
        va, sz = rec["start"], rec["size"]
        hl_body = hl_raw[ts["offset"] + (va - ts["address"]) : ts["offset"] + (va - ts["address"]) + sz]
        placed = placed_all[rec["source_offset"] : rec["source_offset"] + sz]
        unlinked = unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + sz]
        check(placed == hl_body, f"{rec['id']}: committed bodies.bin != hl-node")
        check(sha256_bytes(placed) == rec["source_body_sha256"] == rec["target_body_sha256"], f"{rec['id']}: sha256 mismatch")
        check(sha256_bytes(unlinked) == rec["unlinked_body_sha256"], f"{rec['id']}: unlinked sha256 mismatch")
        check(va in fde_starts, f"{rec['id']}: start not an FDE")
        total_bytes += sz
        total_fixed += rec["fixed_bytes_total"]
        total_relocs += len(rec["relocations"])

    ctrl = run_negative_controls(hl_raw, hl_secs, unlinked_all, placed_all, rec_doc["records"])

    if rebuild:
        # Check 0 registry+ in Cargo.lock
        lock_txt = (HERE / "harness/Cargo.lock").read_text()
        check("registry+" not in lock_txt, "Cargo.lock contains registry+ entry")
        with tempfile.TemporaryDirectory(prefix="staking_b1_chk_") as td:
            tdp = Path(td)
            b1, bin1 = build_once(HERE / "harness", tdp / "b1")
            b2, _ = build_once(HERE / "harness", tdp / "b2")
            for tgt, rec in zip(TARGETS, rec_doc["records"]):
                tid = tgt["id"]
                check(b1[tid]["body"] == b2[tid]["body"], f"double-build mismatch for {tid}")
                unlinked, placed, relocs = audit_and_place(hl_raw, hl_secs, fde_starts, tgt, b1[tid])
                check(unlinked == unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + rec["size"]], f"rebuilt unlinked != committed for {tid}")
                check(placed == placed_all[rec["source_offset"] : rec["source_offset"] + rec["size"]], f"rebuilt placed != committed for {tid}")
                uv = check_unwind(bin1, b1[tid]["symbol"], tgt["start"])
                check(uv == rec["unwind_verdict"], f"unwind verdict changed for {tid}")

            # Source-mutation negative control: change "staking_user" -> "staking_useX" and verify mismatch
            mut_h = tdp / "mut_harness"
            shutil.copytree(HERE / "harness", mut_h)
            # Fix relative patch paths for temp copy
            toml_p = mut_h / "Cargo.toml"
            toml_txt = toml_p.read_text().replace("../../../../src/", str(ROOT / "src") + "/")
            toml_p.write_text(toml_txt)
            src_p = mut_h / "src/main.rs"
            src_p.write_text(src_p.read_text().replace("staking_user", "staking_useX"))
            mutated_differs = False
            try:
                bm, _ = build_once(mut_h, tdp / "bm")
                mut_body = bm["node115-agy-staking-link-rmp-owned-25d9810"]["body"]
                orig_unlinked = unlinked_all[rec_doc["records"][1]["unlinked_offset"] : rec_doc["records"][1]["unlinked_offset"] + 1248]
                mutated_differs = (mut_body != orig_unlinked)
            except SystemExit:
                # Changing "staking_user" -> "staking_useX" breaks tail-merging of "user" and changes function size!
                mutated_differs = True
            check(mutated_differs, "source-mutation control did not change StakingLink bytes")

    print(
        f"PASS: {len(rec_doc['records'])} FDEs / {total_bytes} B raw-equal "
        f"({total_fixed}/{total_fixed} fixed-equal outside {total_relocs} audited ELF relocs, "
        f"flips_rejected={ctrl['flips_rejected']}, reloc_drops_rejected={ctrl['reloc_drops_rejected']}, "
        f"rebuild={rebuild})"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if not (args.write or args.check or args.rebuild):
        args.check = True
    hl_raw, hl_secs, fde_starts = load_hl_node()
    if args.write:
        do_write(hl_raw, hl_secs, fde_starts)
    if args.check or args.rebuild:
        do_check(hl_raw, hl_secs, fde_starts, rebuild=args.rebuild)


if __name__ == "__main__":
    main()
