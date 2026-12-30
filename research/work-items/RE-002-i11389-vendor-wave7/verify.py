#!/usr/bin/env python3
"""Offline verifier and generator for RE-002-i11389-vendor-wave7 (Node #115).

Covers 4 net-new complete .eh_frame FDEs (4,236 B) from repo-vendored crates:
  1. 0x29f8bc0..0x29f8f33 (883 B)  rayon 1.10.0 bridge_producer_consumer::helper (Row112)
  2. 0x29fb660..0x29fb9d3 (883 B)  rayon 1.10.0 bridge_producer_consumer::helper (Row112 twin)
  3. 0x35c8800..0x35c8cda (1,242 B) rayon-core 1.12.1 + crossbeam-deque 0.8.5 join_context (DropB)
  4. 0x35c8ce0..0x35c91ac (1,228 B) rayon-core 1.12.1 + crossbeam-deque 0.8.5 join_context (Drop40)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE / "harness"
NODE115_ELF = ROOT / "artifacts" / "node" / "115" / "hl-node"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

B_RAYON_FLAGS = [
    "-Ccodegen-units=3",
    "--cfg=d0", "--cfg=d2", "--cfg=d3", "--cfg=d4", "--cfg=d5",
    "--cfg=d9", "--cfg=d10", "--cfg=d11", "--cfg=d12", "--cfg=d13",
    "--cfg=d14", "--cfg=d15", "--cfg=d16", "--cfg=d17",
    "--cfg=f1", "--cfg=f2", "--cfg=f4", "--cfg=f5", "--cfg=f6", "--cfg=f7",
    "--cfg=w3", "--cfg=w4", "--cfg=w6", "--cfg=w7",
]

B_JOINS_FLAGS = [
    "-Ccodegen-units=3",
    "--cfg=w0", "--cfg=w1",
]

TARGETS = [
    {
        "id": "node115-i11389-w7-rayon-helper-row112-29f8bc0",
        "start": 0x29F8BC0,
        "end": 0x29F8F33,
        "package": "b_rayon",
        "flags": B_RAYON_FLAGS,
        "sym_prefix": "_RINvNvNtNtCs",
        "sym_contains": ["bridge_producer_consumer6helper", "filter_rows_112"],
        "logical_symbol": "rayon::iter::plumbing::bridge_producer_consumer::helper<IterProducer<Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>>",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<0x70-byte Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>> (0x29f8bc0, 883 B)",
    },
    {
        "id": "node115-i11389-w7-rayon-helper-row112-29fb660",
        "start": 0x29FB660,
        "end": 0x29FB9D3,
        "package": "b_rayon",
        "flags": B_RAYON_FLAGS,
        "sym_prefix": "_RINvNvNtNtCs",
        "sym_contains": ["bridge_producer_consumer6helper", "filter_rows_112"],
        "logical_symbol": "rayon::iter::plumbing::bridge_producer_consumer::helper<IterProducer<Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>>",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "rayon 1.10.0 bridge_producer_consumer::helper<IterProducer<0x70-byte Row112>, MapConsumer<FilterMapConsumer<ListVecConsumer>>> twin (0x29fb660, 883 B)",
    },
    {
        "id": "node115-i11389-w7-rayon-core-join-dropb-35c8800",
        "start": 0x35C8800,
        "end": 0x35C8CDA,
        "package": "b_joins",
        "flags": B_JOINS_FLAGS,
        "sym_prefix": "_RNCINvNtCs",
        "sym_contains": ["join_context", "CollectResult", "par_map_2"],
        "logical_symbol": "rayon_core::join::join_context<bridge_producer_consumer::helper<IterProducer<u64>, MapConsumer<CollectConsumer<DropB>>>::{{closure}}>",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "rayon-core 1.12.1 + crossbeam-deque 0.8.5 join_context closure for CollectResult<Vec<Option<DropErr112>>> (0x35c8800, 1,242 B)",
    },
    {
        "id": "node115-i11389-w7-rayon-core-join-drop40-35c8ce0",
        "start": 0x35C8CE0,
        "end": 0x35C91AC,
        "package": "b_joins",
        "flags": B_JOINS_FLAGS,
        "sym_prefix": "_RNCINvNtCs",
        "sym_contains": ["join_context", "CollectResult", "par_map_1"],
        "logical_symbol": "rayon_core::join::join_context<bridge_producer_consumer::helper<IterProducer<u64>, MapConsumer<CollectConsumer<Drop40>>>::{{closure}}>",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "rayon-core 1.12.1 + crossbeam-deque 0.8.5 join_context closure for CollectResult<Drop40> (0x35c8ce0, 1,228 B)",
    },
]

# 4 source negative controls (mutating target semantics in harness copy and verifying rejection)
SOURCE_CONTROLS = [
    {
        "name": "row112_swap_zero_check_order_29f8bc0",
        "target_id": "node115-i11389-w7-rayon-helper-row112-29f8bc0",
        "rel_path": "b_rayon/src/rows.rs",
        "find": "if o.u[2] == 0 && o.b[2] == 0",
        "replace": "if o.b[2] == 0 && o.u[2] == 0",
    },
    {
        "name": "row112_stride_0x70_to_0x78_29fb660",
        "target_id": "node115-i11389-w7-rayon-helper-row112-29fb660",
        "rel_path": "u/src/lib.rs",
        "find": "pub r: [u64; 5],",
        "replace": "pub r: [u64; 6],",
    },
    {
        "name": "dropb_nounwind_drop_35c8800",
        "target_id": "node115-i11389-w7-rayon-core-join-dropb-35c8800",
        "rel_path": "b_joins/src/main.rs",
        "find": "impl Drop for DropErr {\n    #[inline(never)]\n    fn drop(&mut self) {\n        if black_box(false) { panic!(); }\n        black_box(self);\n    }\n}",
        "replace": "impl Drop for DropErr {\n    #[inline(never)]\n    fn drop(&mut self) {\n        black_box(self);\n    }\n}",
    },
    {
        "name": "drop40_size_40_to_32_35c8ce0",
        "target_id": "node115-i11389-w7-rayon-core-join-drop40-35c8ce0",
        "rel_path": "b_joins/src/main.rs",
        "find": "pub struct Drop40(pub [u64; 2], pub DropInner);\n",
        "replace": "pub struct Drop40(pub [u64; 1], pub DropInner);\n",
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


def read_elf_text_slice(elf_path: Path, va: int, size: int) -> bytes:
    out = subprocess.check_output(["readelf", "-SW", str(elf_path)], text=True)
    text_va = text_off = None
    for line in out.splitlines():
        if " .text " in line:
            parts = line.split()
            idx = parts.index(".text")
            text_va = int(parts[idx + 2], 16)
            text_off = int(parts[idx + 3], 16)
            break
    if text_va is None or text_off is None:
        raise RuntimeError("failed to locate .text in target ELF")
    with elf_path.open("rb") as f:
        f.seek(text_off + (va - text_va))
        return f.read(size)


def parse_obj_funcs(obj_path: Path) -> list[dict[str, Any]]:
    """Parse ELF64 relocatable .rcgu.o file and return defined function bodies + SHT_RELA relocs."""
    raw = obj_path.read_bytes()
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise RuntimeError(f"not ELF64 LE: {obj_path}")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", raw, off
        )
        shdrs.append({
            "idx": i, "name_off": sh_name, "type": sh_type, "flags": sh_flags,
            "offset": sh_offset, "size": sh_size, "link": sh_link, "info": sh_info,
            "entsize": sh_entsize,
        })
    shstr = raw[shdrs[e_shstrndx]["offset"] : shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]

    def cstr(buf: bytes, pos: int) -> str:
        end = buf.find(b"\x00", pos)
        return buf[pos : end if end != -1 else len(buf)].decode("utf-8", errors="replace")

    for s in shdrs:
        s["name"] = cstr(shstr, s["name_off"])

    symtab = next(s for s in shdrs if s["type"] == 2)  # SHT_SYMTAB
    strtab = shdrs[symtab["link"]]
    strbuf = raw[strtab["offset"] : strtab["offset"] + strtab["size"]]
    nsyms = symtab["size"] // symtab["entsize"]
    syms = []
    for i in range(nsyms):
        off = symtab["offset"] + i * symtab["entsize"]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, off)
        syms.append({
            "name": cstr(strbuf, st_name),
            "type": st_info & 0xF,
            "shndx": st_shndx,
            "value": st_value,
            "size": st_size,
        })

    rela_by_sec: dict[int, list[dict[str, Any]]] = {}
    for s in shdrs:
        if s["type"] == 4:  # SHT_RELA
            entries = []
            nrel = s["size"] // s["entsize"]
            for i in range(nrel):
                off = s["offset"] + i * s["entsize"]
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, off)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[r_sym]["name"] if r_sym < len(syms) else ""
                entries.append({
                    "offset": int(r_offset),
                    "kind": int(r_type),
                    "addend": int(r_addend),
                    "width": 8 if r_type == 1 else 4,
                    "symbol": sym_name,
                })
            rela_by_sec[s["info"]] = entries

    funcs = []
    for sym in syms:
        if sym["type"] == 2 and sym["size"] > 0 and 0 < sym["shndx"] < len(shdrs):
            sec = shdrs[sym["shndx"]]
            if not sec["name"].startswith(".text"):
                continue
            body = raw[sec["offset"] + sym["value"] : sec["offset"] + sym["value"] + sym["size"]]
            rels = []
            for r in rela_by_sec.get(sym["shndx"], []):
                if sym["value"] <= r["offset"] < sym["value"] + sym["size"]:
                    row: dict[str, Any] = {
                        "offset": int(r["offset"] - sym["value"]),
                        "width": int(r["width"]),
                        "kind": int(r["kind"]),
                        "addend": int(r["addend"]),
                    }
                    if r["kind"] == 22:
                        row["relaxation"] = "gottpoff-ie-le"
                    rels.append(row)
            rels.sort(key=lambda x: x["offset"])
            funcs.append({
                "symbol": sym["name"],
                "body": body,
                "relocations": rels,
                "object": obj_path.name,
            })
    return funcs


def build_package(manifest_path: Path, target_dir: Path, package: str, flags: list[str], cargo_home: Path) -> list[dict[str, Any]]:
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for p in deps_dir.glob(f"{package}-*"):
            if p.is_file():
                p.unlink()
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(manifest_path),
        "--target-dir", str(target_dir),
        "-p", package, "-j4", "--",
        "-Csave-temps", "-Csymbol-mangling-version=v0", "-Clinker=true",
        *flags,
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"build failed for {package}:\n{r.stderr[-4000:]}")
    funcs: list[dict[str, Any]] = []
    for obj in sorted(deps_dir.glob(f"{package}-*.rcgu.o")):
        funcs.extend(parse_obj_funcs(obj))
    return funcs


def extract_all(manifest_path: Path, target_dir: Path, cargo_home: Path) -> dict[str, dict[str, Any]]:
    built_by_pkg: dict[str, list[dict[str, Any]]] = {}
    for t in TARGETS:
        pkg = t["package"]
        if pkg not in built_by_pkg:
            built_by_pkg[pkg] = build_package(manifest_path, target_dir, pkg, t["flags"], cargo_home)

    matched: dict[str, dict[str, Any]] = {}
    for t in TARGETS:
        want_len = t["end"] - t["start"]
        cands = [
            f for f in built_by_pkg[t["package"]]
            if f["symbol"].startswith(t["sym_prefix"])
            and all(sub in f["symbol"] for sub in t["sym_contains"])
        ]
        exact_len = [f for f in cands if len(f["body"]) == want_len]
        if not exact_len:
            sizes = sorted(len(f["body"]) for f in cands)
            raise RuntimeError(f"{t['id']}: no candidate of length {want_len} (found sizes={sizes})")
        # Pick the candidate matching target best (unique per package/symbol here)
        if len(exact_len) == 1:
            matched[t["id"]] = exact_len[0]
        else:
            # Prefer non-.llvm internalized copy if present, else first deterministic
            non_llvm = [f for f in exact_len if ".llvm." not in f["symbol"]]
            matched[t["id"]] = non_llvm[0] if non_llvm else exact_len[0]
    return matched


def mask_body(body: bytes, relocations: list[dict[str, Any]]) -> bytes:
    buf = bytearray(body)
    for r in relocations:
        off, w = r["offset"], r["width"]
        for i in range(off, off + w):
            buf[i] = 0
    return bytes(buf)


def run_source_controls(base_target_dir: Path, cargo_home: Path) -> list[dict[str, Any]]:
    results = []
    target_by_id = {t["id"]: t for t in TARGETS}
    for ctrl in SOURCE_CONTROLS:
        t = target_by_id[ctrl["target_id"]]
        want_len = t["end"] - t["start"]
        tbody = read_elf_text_slice(NODE115_ELF, t["start"], want_len)
        with tempfile.TemporaryDirectory(prefix="hl115_w7_ctrl_") as tmp:
            tmp_root = Path(tmp) / "harness"
            shutil.copytree(HARNESS, tmp_root)
            # Rewrite relative patch paths in copied Cargo.toml to absolute paths into ROOT
            ct = tmp_root / "Cargo.toml"
            txt = ct.read_text(encoding="utf-8")
            txt = txt.replace("../../../../", str(ROOT) + "/")
            txt = txt.replace("../../RE-002-node115-rayon-bridge-jobs/", str(ROOT / "research" / "work-items" / "RE-002-node115-rayon-bridge-jobs") + "/")
            ct.write_text(txt, encoding="utf-8")
            src = tmp_root / ctrl["rel_path"]
            stxt = src.read_text(encoding="utf-8")
            if ctrl["find"] not in stxt:
                raise RuntimeError(f"negative control {ctrl['name']} pattern not found in {ctrl['rel_path']}")
            src.write_text(stxt.replace(ctrl["find"], ctrl["replace"], 1), encoding="utf-8")
            if ctrl["name"] == "drop40_size_40_to_32_35c8ce0":
                src.write_text(src.read_text(encoding="utf-8").replace("assert!(std::mem::size_of::<Drop40>() == 0x28);", "assert!(std::mem::size_of::<Drop40>() == 0x20);").replace("assert!(std::mem::offset_of!(Drop40, 1) == 0x10);", "assert!(std::mem::offset_of!(Drop40, 1) == 0x08);").replace("Drop40([1, 2],", "Drop40([1],"), encoding="utf-8")
            ctrl_target = Path(tmp) / "target"
            # Reuse precompiled dependency artifacts? Safer: fresh build in ctrl_target or share base_target_dir copy
            funcs = build_package(ct, ctrl_target, t["package"], t["flags"], cargo_home)
            cands = [
                f for f in funcs
                if f["symbol"].startswith(t["sym_prefix"])
                and all(sub in f["symbol"] for sub in t["sym_contains"])
            ]
            min_diffs = want_len
            for f in cands:
                if len(f["body"]) != want_len:
                    min_diffs = min(min_diffs, abs(len(f["body"]) - want_len) + 1)
                else:
                    cmp_res = byte_progress.compare(f["body"], tbody, f["relocations"])
                    min_diffs = min(min_diffs, len(cmp_res["non_relocation_difference_offsets"]))
            rejected = min_diffs > 0
            if not rejected:
                raise RuntimeError(f"negative control {ctrl['name']} was NOT rejected (min_diffs=0)")
            results.append({
                "name": ctrl["name"],
                "target_id": ctrl["target_id"],
                "rejected": True,
                "min_non_reloc_diffs": int(min_diffs),
            })
    return results


def run_byte_flip_controls(records: list[dict[str, Any]], bodies: bytes) -> int:
    rejected = 0
    for r in records:
        body = bytearray(bodies[r["source_offset"] : r["source_offset"] + r["source_length"]])
        tbody = read_elf_text_slice(NODE115_ELF, r["start"], r["source_length"])
        covered = set()
        for rel in r["relocations"]:
            for off in range(rel["offset"], rel["offset"] + rel["width"]):
                covered.add(off)
        flip_at = next(i for i in range(len(body)) if i not in covered)
        body[flip_at] ^= 0x01
        cmp_res = byte_progress.compare(bytes(body), tbody, r["relocations"])
        if cmp_res["relocation_qualified"] or not cmp_res["non_relocation_difference_offsets"]:
            raise RuntimeError(f"byte-flip control failed to reject on {r['id']}")
        rejected += 1
    return rejected


def run_rust_unit_tests(target_dir: Path, cargo_home: Path) -> int:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    r = subprocess.run(
        [
            "cargo", "+1.95.0", "test", "--lib", "-p", "u",
            "--offline", "--locked",
            "--manifest-path", str(HARNESS / "Cargo.toml"),
            "--target-dir", str(target_dir),
        ],
        env=env, capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"cargo test --lib failed:\n{r.stdout}\n{r.stderr}")
    m = re.search(r"(\d+) passed; 0 failed", r.stdout)
    if not m:
        raise RuntimeError(f"unexpected cargo test output:\n{r.stdout}")
    return int(m.group(1))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild and write bodies.bin + records.json")
    ap.add_argument("--check", action="store_true", help="Rebuild and verify against pinned bodies.bin + records.json")
    ap.add_argument("--double-build", action="store_true", help="Verify deterministic double-build")
    ap.add_argument("--controls", action="store_true", help="Run source + byte-flip negative controls")
    args = ap.parse_args()
    if not (args.generate or args.check):
        args.check = True

    if not NODE115_ELF.is_file():
        raise SystemExit(f"missing target ELF: {NODE115_ELF}")
    elf_sha = sha256_file(NODE115_ELF)
    if elf_sha != NODE115_SHA256:
        raise SystemExit(f"target ELF sha256 mismatch: {elf_sha}")

    with tempfile.TemporaryDirectory(prefix="hl115_w7_build_") as tmp:
        tmp_path = Path(tmp)
        empty_cargo_home = tmp_path / "cargo_home"
        empty_cargo_home.mkdir()
        tdir1 = tmp_path / "target1"

        rust_tests_passed = run_rust_unit_tests(tdir1, empty_cargo_home)
        matched1 = extract_all(HARNESS / "Cargo.toml", tdir1, empty_cargo_home)

        chunks = []
        records = []
        offset = 0
        total_raw_eq = 0
        total_relocs = 0
        for t in TARGETS:
            f = matched1[t["id"]]
            body = f["body"]
            rels = f["relocations"]
            tbody = read_elf_text_slice(NODE115_ELF, t["start"], t["end"] - t["start"])
            cmp_res = byte_progress.compare(body, tbody, rels)
            if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
                raise SystemExit(
                    f"REJECT {t['id']}: qual={cmp_res['relocation_qualified']} "
                    f"diffs={cmp_res['non_relocation_difference_offsets'][:10]}"
                )
            rec = {
                "id": t["id"],
                "start": int(t["start"]),
                "end": int(t["end"]),
                "component": t["component"],
                "dependency": t["dependency"],
                "label": t["label"],
                "logical_symbol": t["logical_symbol"],
                "source_offset": int(offset),
                "source_length": int(len(body)),
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tbody),
                "raw_equal_bytes": int(cmp_res["raw_equal_bytes"]),
                "non_relocation_diffs": int(len(cmp_res["non_relocation_difference_offsets"])),
                "relocation_qualified": True,
                "relocations": rels,
            }
            records.append(rec)
            chunks.append(body)
            offset += len(body)
            total_raw_eq += rec["raw_equal_bytes"]
            total_relocs += len(rels)

        bodies1 = b"".join(chunks)

        double_ok = False
        if args.double_build:
            tdir2 = tmp_path / "target2"
            matched2 = extract_all(HARNESS / "Cargo.toml", tdir2, empty_cargo_home)
            bodies2 = b"".join(matched2[t["id"]]["body"] for t in TARGETS)
            if bodies1 != bodies2:
                raise SystemExit("REJECT non-deterministic double-build")
            for t in TARGETS:
                if matched1[t["id"]]["relocations"] != matched2[t["id"]]["relocations"]:
                    raise SystemExit(f"REJECT relocation mismatch on double-build for {t['id']}")
            double_ok = True

        neg_controls = []
        byte_flips = run_byte_flip_controls(records, bodies1)
        if args.controls:
            neg_controls = run_source_controls(tdir1, empty_cargo_home)

        if args.generate:
            (HERE / "bodies.bin").write_bytes(bodies1)
            doc = {
                "work_item": "RE-002-i11389-vendor-wave7",
                "issue": "#11389",
                "target_sha256": NODE115_SHA256,
                "bodies_file": "bodies.bin",
                "bodies_sha256": sha256_bytes(bodies1),
                "total_bytes": int(len(bodies1)),
                "total_raw_equal_bytes": int(total_raw_eq),
                "total_relocations": int(total_relocs),
                "deterministic_double_build": double_ok,
                "empty_cargo_home_verified": True,
                "rust_unit_tests_passed": rust_tests_passed,
                "byte_flip_controls_rejected": byte_flips,
                "negative_controls": neg_controls,
                "records": records,
            }
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            print(
                f"GENERATED {len(records)} records, {len(bodies1)} B "
                f"({total_raw_eq}/{len(bodies1)} raw-eq = {100.0*total_raw_eq/len(bodies1):.2f}%, "
                f"{total_relocs} relocs, 0 diffs, bodies.bin={doc['bodies_sha256']})"
            )
            return

        # --check mode: verify pinned bodies.bin & records.json cleanly (path-independent!)
        pinned_bodies = (HERE / "bodies.bin").read_bytes()
        pinned_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        if sha256_bytes(pinned_bodies) != pinned_doc["bodies_sha256"]:
            raise SystemExit("REJECT pinned bodies.bin sha256 mismatch")
        if len(pinned_doc["records"]) != len(records):
            raise SystemExit("REJECT pinned records count mismatch")
        for pr, nr in zip(pinned_doc["records"], records):
            if (pr["id"], pr["start"], pr["end"], pr["source_length"]) != (nr["id"], nr["start"], nr["end"], nr["source_length"]):
                raise SystemExit(f"REJECT record metadata mismatch on {pr['id']}")
            if pr["relocations"] != nr["relocations"]:
                raise SystemExit(f"REJECT canonical relocations mismatch on {pr['id']}")
            pchunk = pinned_bodies[pr["source_offset"] : pr["source_offset"] + pr["source_length"]]
            nchunk = bodies1[nr["source_offset"] : nr["source_offset"] + nr["source_length"]]
            if mask_body(pchunk, pr["relocations"]) != mask_body(nchunk, nr["relocations"]):
                raise SystemExit(f"REJECT masked machine-code mismatch on {pr['id']}")
            # Also verify raw bodies match bit-for-bit (since .rcgu.o relocatable objects zero reloc fields)
            if pchunk != nchunk:
                raise SystemExit(f"REJECT raw .rcgu.o body mismatch on {pr['id']}")
            tbody = read_elf_text_slice(NODE115_ELF, pr["start"], pr["source_length"])
            cmp_res = byte_progress.compare(pchunk, tbody, pr["relocations"])
            if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
                raise SystemExit(f"REJECT pinned body failed byte_progress.compare on {pr['id']}")

        print(
            f"VERIFIED {len(records)} FDEs ({len(pinned_bodies)} B, "
            f"{total_raw_eq}/{len(pinned_bodies)} raw-eq = {100.0*total_raw_eq/len(pinned_bodies):.2f}%, "
            f"{total_relocs} relocs, 0 diffs, rust_tests={rust_tests_passed}, "
            f"byte_flips={byte_flips}, src_ctrls={len(neg_controls)}, double_build={double_ok})"
        )


if __name__ == "__main__":
    main()
