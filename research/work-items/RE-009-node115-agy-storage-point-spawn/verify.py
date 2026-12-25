#!/usr/bin/env python3
"""Verify Tokio 1.53.1 Spawner::spawn_blocking (0x2b3ddb0) for Node #115 archive point reads.

Pure Python stdlib + repo tools/ (no pyelftools or capstone required).
Read-only on artifacts/node/115/hl-node; never executes hl-node.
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
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress
import elf_index
import fde_extents

TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_START = 0x2B3DDB0
WINDOW_END = 0x2B3E09B
WINDOW_LEN = WINDOW_END - WINDOW_START
PACKET_DIR = Path(__file__).resolve().parent
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf64_sections(blob: bytes) -> list[dict]:
    if blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise ValueError("Not a little-endian ELF64 object")
    e_shoff, = struct.unpack_from("<Q", blob, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    raw_secs = []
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
        ) = struct.unpack_from("<IIQQQQIIQQ", blob, off)
        raw_secs.append(
            {
                "index": i,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = raw_secs[e_shstrndx]
    shstr_data = blob[shstr["offset"] : shstr["offset"] + shstr["size"]]
    for s in raw_secs:
        end = shstr_data.find(b"\x00", s["name_off"])
        s["name"] = shstr_data[s["name_off"] : end].decode("utf-8", "replace")
    return raw_secs


def extract_spawn_blocking(obj_dir: Path) -> tuple[bytes, list[dict], str]:
    hits = []
    for obj_path in sorted(glob.glob(str(obj_dir / "driver.*.rcgu.o"))):
        blob = Path(obj_path).read_bytes()
        secs = parse_elf64_sections(blob)
        symtab = next((s for s in secs if s["type"] == 2), None)
        if symtab is None:
            continue
        strtab = secs[symtab["link"]]
        str_data = blob[strtab["offset"] : strtab["offset"] + strtab["size"]]
        count = symtab["size"] // symtab["entsize"]
        symbols = []
        for idx in range(count):
            off = symtab["offset"] + idx * symtab["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", blob, off
            )
            end = str_data.find(b"\x00", st_name)
            name = str_data[st_name:end].decode("utf-8", "replace")
            symbols.append((name, st_shndx, st_value, st_size))
        for name, st_shndx, st_value, st_size in symbols:
            if "spawn_blocking" in name and st_size == WINDOW_LEN and 0 < st_shndx < len(secs):
                sec = secs[st_shndx]
                body = blob[sec["offset"] + st_value : sec["offset"] + st_value + st_size]
                rel_sec = next(
                    (s for s in secs if s["type"] == 4 and s["info"] == st_shndx),
                    None,
                )
                relocs = []
                if rel_sec is not None:
                    rcount = rel_sec["size"] // rel_sec["entsize"]
                    for ridx in range(rcount):
                        roff = rel_sec["offset"] + ridx * rel_sec["entsize"]
                        r_offset, r_info, r_addend = struct.unpack_from("<QQq", blob, roff)
                        local_off = r_offset - st_value
                        if 0 <= local_off < st_size:
                            r_type = r_info & 0xFFFFFFFF
                            r_sym = r_info >> 32
                            rsym_name = symbols[r_sym][0] if r_sym < len(symbols) else ""
                            if not rsym_name and r_sym < len(symbols) and 0 < symbols[r_sym][1] < len(secs):
                                rsym_name = secs[symbols[r_sym][1]]["name"]
                            relocs.append(
                                {
                                    "offset": local_off,
                                    "width": 4,
                                    "kind": r_type,
                                    "addend": r_addend,
                                    "symbol": rsym_name,
                                }
                            )
                relocs.sort(key=lambda r: r["offset"])
                hits.append((body, relocs, name))
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 spawn_blocking symbol of {WINDOW_LEN} B in {obj_dir}, found {len(hits)}")
    return hits[0]


def load_target_window() -> tuple[bytes, dict]:
    raw = TARGET_PATH.read_bytes()
    actual_sha = sha256_bytes(raw)
    if actual_sha != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")
    secs = {s["name"]: s for s in elf_index.sections(raw)}
    text = secs[".text"]
    off = text["offset"] + (WINDOW_START - text["address"])
    target_bytes = raw[off : off + WINDOW_LEN]
    _, fde_rows, _ = fde_extents.fde_extents(raw)
    fde = next((r for r in fde_rows if r["start"] == WINDOW_START), None)
    if fde is None or fde["end"] != WINDOW_END:
        raise RuntimeError(f"FDE mismatch for {hex(WINDOW_START)}: {fde}")
    return target_bytes, fde


def run_negative_controls(source: bytes, target: bytes, relocs: list[dict], target_full: bytes) -> dict:
    # 1. Every fixed (non-relocation) byte single-bit flip must fail relocation_qualified
    masked = set()
    for r in relocs:
        masked.update(range(r["offset"], r["offset"] + r["width"]))
    fixed_offsets = [i for i in range(len(source)) if i not in masked]
    for idx in fixed_offsets:
        mut = bytearray(source)
        mut[idx] ^= 0x01
        res = byte_progress.compare(bytes(mut), target, relocs)
        if res["relocation_qualified"]:
            raise RuntimeError(f"Negative control failed: fixed byte flip at +{idx} still qualified")
    # 2. Dropping any relocation whose bytes differ must fail
    dropped_rejected = 0
    for i, r in enumerate(relocs):
        sub_relocs = relocs[:i] + relocs[i + 1 :]
        res = byte_progress.compare(source, target, sub_relocs)
        if not res["relocation_qualified"]:
            dropped_rejected += 1
    if dropped_rejected == 0:
        raise RuntimeError("Negative control failed: dropping relocations did not fail")
    # 3. Shifted target window (+1 byte) must fail
    secs = {s["name"]: s for s in elf_index.sections(target_full)}
    text = secs[".text"]
    off = text["offset"] + (WINDOW_START - text["address"])
    shifted = target_full[off + 1 : off + 1 + WINDOW_LEN]
    if byte_progress.compare(source, shifted, relocs)["relocation_qualified"]:
        raise RuntimeError("Negative control failed: shifted window qualified")
    # 4. Truncated body must fail
    trunc_failed = False
    try:
        byte_progress.compare(source[:-1], target, relocs)
    except Exception:
        trunc_failed = True
    if not trunc_failed:
        raise RuntimeError("Negative control failed: truncated body did not raise")
    return {
        "fixed_byte_flips_rejected": len(fixed_offsets),
        "dropped_reloc_controls_rejected": dropped_rejected,
        "shifted_window_rejected": True,
        "truncated_body_rejected": True,
    }


def rebuild_and_extract(build_dir: Path | None = None) -> tuple[bytes, list[dict], str]:
    cleanup = False
    if build_dir is None:
        build_dir = Path(tempfile.mkdtemp(prefix="agy-point-spawn-"))
        cleanup = True
    try:
        subprocess.run(
            ["bash", str(PACKET_DIR / "build.sh"), str(build_dir)],
            cwd=str(ROOT),
            check=True,
        )
        body_a, relocs_a, sym_a = extract_spawn_blocking(build_dir / "a")
        body_b, relocs_b, _ = extract_spawn_blocking(build_dir / "b")
        if body_a != body_b or relocs_a != relocs_b:
            raise RuntimeError("Deterministic double-build mismatch between runs a and b")
        return body_a, relocs_a, sym_a
    finally:
        if cleanup:
            shutil.rmtree(build_dir, ignore_errors=True)


def verify(rebuild: bool = False, write: bool = False, build_dir: Path | None = None) -> dict:
    target_bytes, fde = load_target_window()
    target_full = TARGET_PATH.read_bytes()

    if write:
        body, relocs, sym = rebuild_and_extract(build_dir)
        BODIES_PATH.write_bytes(body)
        cmp_res = byte_progress.compare(body, target_bytes, relocs)
        if not cmp_res["relocation_qualified"]:
            raise RuntimeError(f"Fresh rebuild did not qualify: {cmp_res}")
        controls = run_negative_controls(body, target_bytes, relocs, target_full)
        doc = {
            "schema_version": 1,
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "component": "storage",
            "dependency": "vendored-crates",
            "records": [
                {
                    "id": "node115-agy-storage-point-spawn-2b3ddb0",
                    "symbol": sym,
                    "start": WINDOW_START,
                    "end": WINDOW_END,
                    "length": WINDOW_LEN,
                    "fde_start": fde["start"],
                    "fde_end": fde["end"],
                    "source_offset": 0,
                    "source_body_sha256": sha256_bytes(body),
                    "target_body_sha256": sha256_bytes(target_bytes),
                    "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                    "relocation_bytes": cmp_res["relocation_bytes"],
                    "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                    "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                    "relocation_qualified": cmp_res["relocation_qualified"],
                    "relocations": relocs,
                    "negative_controls": controls,
                }
            ],
        }
        RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n")
        return doc

    doc = json.loads(RECORDS_PATH.read_text())
    if doc["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("records.json target_sha256 mismatch")
    rec = doc["records"][0]
    body = BODIES_PATH.read_bytes()
    if len(body) != WINDOW_LEN or sha256_bytes(body) != rec["source_body_sha256"]:
        raise RuntimeError("bodies.bin hash/length mismatch")
    if sha256_bytes(target_bytes) != rec["target_body_sha256"]:
        raise RuntimeError("target_body_sha256 mismatch")
    if rebuild:
        rebuilt_body, rebuilt_relocs, _ = rebuild_and_extract(build_dir)
        if rebuilt_body != body:
            raise RuntimeError("Rebuilt body differs from committed bodies.bin")
        if rebuilt_relocs != rec["relocations"]:
            raise RuntimeError("Rebuilt relocations differ from committed records.json")
    cmp_res = byte_progress.compare(body, target_bytes, rec["relocations"])
    if not cmp_res["relocation_qualified"]:
        raise RuntimeError(f"Comparison failed: {cmp_res}")
    if cmp_res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
        raise RuntimeError("raw_equal_bytes mismatch")
    controls = run_negative_controls(body, target_bytes, rec["relocations"], target_full)
    if controls["fixed_byte_flips_rejected"] != cmp_res["non_relocation_bytes"]:
        raise RuntimeError("Fixed-byte negative control count mismatch")
    return {"comparison": cmp_res, "controls": controls}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin + records.json")
    ap.add_argument("--rebuild", action="store_true", help="Run live offline double-build and verify byte equality")
    ap.add_argument("--check", action="store_true", help="Verify committed bodies.bin and records.json")
    ap.add_argument("--build-dir", type=Path, default=None, help="Optional build dir for --write/--rebuild")
    args = ap.parse_args()
    res = verify(rebuild=args.rebuild, write=args.write, build_dir=args.build_dir)
    if args.write:
        r = res["records"][0]
        print(
            f"WROTE 0x{r['start']:x}..0x{r['end']:x} ({r['length']} B): "
            f"{r['raw_equal_bytes']}/{r['length']} raw-eq, "
            f"{r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']} fixed-eq, "
            f"{len(r['relocations'])} relocs, "
            f"{r['negative_controls']['fixed_byte_flips_rejected']} flips rejected"
        )
    else:
        c = res["comparison"]
        nc = res["controls"]
        print(
            f"PASS 0x{WINDOW_START:x}..0x{WINDOW_END:x} ({c['bytes']} B): "
            f"{c['raw_equal_bytes']}/{c['bytes']} raw-eq, "
            f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} fixed-eq, "
            f"qualified={c['relocation_qualified']}, "
            f"{nc['fixed_byte_flips_rejected']} fixed-byte flips rejected"
        )


if __name__ == "__main__":
    main()
