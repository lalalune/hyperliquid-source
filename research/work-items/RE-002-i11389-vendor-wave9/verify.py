#!/usr/bin/env python3
"""Offline verifier and generator for RE-002-i11389-vendor-wave9 (Node #115).

Covers 2 net-new complete .eh_frame FDEs (3,629 B) from repo-vendored serde_json 1.0.154:
  1. 0x159ce70..0x159d51e (1,710 B) <serde_json::value::Value as serde_core::ser::Serialize>::serialize
     (CGU variant 1: format_escaped_str_contents 3x, serialize_i64 1x, serialize_u64 1x)
  2. 0x173edc0..0x173f53f (1,919 B) <serde_json::value::Value as serde_core::ser::Serialize>::serialize
     (CGU variant 2: serialize_str 3x, itoa::write<u64> 1x, i64 inlined)
"""
from __future__ import annotations

import argparse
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

TARGETS = [
    {
        "id": "node115-i11389-w9-serde-json-value-serialize-159ce70",
        "start": 0x159CE70,
        "end": 0x159D51E,
        "bin": "b_159ce70",
        "cgu": 6,
        "sym_contains": ["serde_json", "Value", "Serialize", "serialize"],
        "logical_symbol": "<serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>> [cgu6]",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "serde_json 1.0.154 Value::serialize<&mut Serializer<&mut Vec<u8>>> CGU variant 1 (0x159ce70, 1,710 B)",
    },
    {
        "id": "node115-i11389-w9-serde-json-value-serialize-173edc0",
        "start": 0x173EDC0,
        "end": 0x173F53F,
        "bin": "b_173edc0",
        "cgu": 5,
        "sym_contains": ["serde_json", "Value", "Serialize", "serialize"],
        "logical_symbol": "<serde_json::value::Value as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>> [cgu5]",
        "component": "foundation",
        "dependency": "vendored-crates",
        "label": "serde_json 1.0.154 Value::serialize<&mut Serializer<&mut Vec<u8>>> CGU variant 2 (0x173edc0, 1,919 B)",
    },
]

SOURCE_CONTROLS = [
    {
        "name": "drop_w_nums_outlining_159ce70",
        "target_id": "node115-i11389-w9-serde-json-value-serialize-159ce70",
        "rel_path": "src/bin/b_159ce70.rs",
        "find": (
            "    let _ = black_box(w_nums(\n"
            "        &mut buf,\n"
            "        black_box(&[-1i64, -2]),\n"
            "        black_box(&di),\n"
            "        black_box(&bi),\n"
            "        black_box(&mi),\n"
            "        black_box(&[1u64, 2]),\n"
            "        black_box(&du),\n"
            "        black_box(&bu),\n"
            "        black_box(&mu),\n"
            "    ));\n"
        ),
        "replace": "    let _ = black_box((&di, &bi, &mi, &du, &bu, &mu));\n",
        "extra_edits": [],
    },
    {
        "name": "drop_keep_val_fn_abi_boundary_173edc0",
        "target_id": "node115-i11389-w9-serde-json-value-serialize-173edc0",
        "rel_path": "src/bin/b_173edc0.rs",
        "find": (
            "    let _ = black_box(ext2::keep_val_fn(\n"
            "        &Value::Null,\n"
            "        &mut serde_json::Serializer::new(&mut buf),\n"
            "    ));\n"
        ),
        "replace": "",
        "extra_edits": [],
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


def build_bin(manifest_path: Path, target_dir: Path, bin_name: str, cgu: int, cargo_home: Path) -> list[dict[str, Any]]:
    deps_dir = target_dir / "release" / "deps"
    if deps_dir.is_dir():
        for p in deps_dir.glob(f"{bin_name}-*"):
            if p.is_file():
                p.unlink()
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    env.pop("RUSTFLAGS", None)
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(manifest_path),
        "--target-dir", str(target_dir),
        "--bin", bin_name, "-j4",
        "--", "-C", f"codegen-units={cgu}", "-C", "save-temps",
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"build failed for {bin_name}:\n{r.stderr[-4000:]}")
    funcs: list[dict[str, Any]] = []
    for obj in sorted(deps_dir.glob(f"{bin_name}-*.{bin_name}.*.rcgu.o")):
        funcs.extend(parse_obj_funcs(obj))
    return funcs


def match_target(funcs: list[dict[str, Any]], spec: dict[str, Any], target_bytes: bytes) -> dict[str, Any]:
    size = spec["end"] - spec["start"]
    cands = [
        f for f in funcs
        if len(f["body"]) == size
        and all(tok in f["symbol"] for tok in spec["sym_contains"])
    ]
    if not cands:
        raise RuntimeError(f"no compiled candidate of size {size} for {spec['id']}")
    best = None
    for f in cands:
        res = byte_progress.compare(f["body"], target_bytes, f["relocations"])
        nrd = len(res["non_relocation_difference_offsets"])
        if best is None or nrd < best[0]:
            best = (nrd, f, res)
    assert best is not None
    nrd, func, res = best
    if nrd != 0 or not res["relocation_qualified"]:
        raise RuntimeError(
            f"{spec['id']} failed strict match: non_reloc_diffs={nrd} reloc_qualified={res['relocation_qualified']}"
        )
    return {
        "id": spec["id"],
        "start": spec["start"],
        "end": spec["end"],
        "length": size,
        "component": spec["component"],
        "dependency": spec["dependency"],
        "label": spec["label"],
        "package": spec["bin"],
        "symbol": spec["logical_symbol"],
        "body": func["body"],
        "relocations": func["relocations"],
        "raw_equal": int(res["raw_equal_bytes"]),
        "non_relocation_diffs": nrd,
        "relocation_qualified": bool(res["relocation_qualified"]),
    }


def build_all(manifest_path: Path, target_dir: Path, cargo_home: Path, elf_path: Path) -> tuple[bytes, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    bodies = bytearray()
    for spec in TARGETS:
        funcs = build_bin(manifest_path, target_dir, spec["bin"], spec["cgu"], cargo_home)
        target_bytes = read_elf_text_slice(elf_path, spec["start"], spec["end"] - spec["start"])
        m = match_target(funcs, spec, target_bytes)
        offset = len(bodies)
        bodies.extend(m["body"])
        records.append({
            "id": m["id"],
            "start": int(m["start"]),
            "end": int(m["end"]),
            "component": m["component"],
            "dependency": m["dependency"],
            "label": m["label"],
            "package": m["package"],
            "symbol": m["symbol"],
            "source_offset": int(offset),
            "source_length": int(m["length"]),
            "source_body_sha256": sha256_bytes(m["body"]),
            "raw_equal": int(m["raw_equal"]),
            "non_relocation_diffs": int(m["non_relocation_diffs"]),
            "relocation_qualified": bool(m["relocation_qualified"]),
            "relocations": m["relocations"],
        })
    return bytes(bodies), records


def run_rust_unit_tests(manifest_path: Path, target_dir: Path, cargo_home: Path) -> tuple[int, str]:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_INCREMENTAL"] = "0"
    env.pop("RUSTFLAGS", None)
    total = 0
    outs = []
    for bin_name in ("b_159ce70", "b_173edc0"):
        cmd = [
            "cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
            "--manifest-path", str(manifest_path),
            "--target-dir", str(target_dir),
            "--bin", bin_name, "-j4",
        ]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"cargo test --bin {bin_name} failed:\n{r.stdout}\n{r.stderr}")
        m = re.search(r"test result: ok\. (\d+) passed; 0 failed;", r.stdout)
        if not m:
            raise RuntimeError(f"could not parse cargo test output:\n{r.stdout}")
        total += int(m.group(1))
        outs.append(r.stdout.strip())
    return total, "\n".join(outs)


def run_byte_flip_controls(bodies: bytes, records: list[dict[str, Any]], elf_path: Path) -> int:
    rejected = 0
    for rec in records:
        chunk = bytearray(bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]])
        covered = set()
        for rel in rec["relocations"]:
            for i in range(rel["offset"], rel["offset"] + rel["width"]):
                covered.add(i)
        flip_pos = next(i for i in range(len(chunk)) if i not in covered)
        chunk[flip_pos] ^= 0x01
        target_bytes = read_elf_text_slice(elf_path, rec["start"], rec["end"] - rec["start"])
        res = byte_progress.compare(bytes(chunk), target_bytes, rec["relocations"])
        if len(res["non_relocation_difference_offsets"]) <= 0 or bool(res["relocation_qualified"]):
            raise RuntimeError(f"byte-flip negative control unexpectedly passed for {rec['id']}")
        rejected += 1
    return rejected


def run_source_controls(elf_path: Path, cargo_home: Path, shared_target_dir: Path) -> list[dict[str, Any]]:
    results = []
    with tempfile.TemporaryDirectory(prefix="w9_ctrl_") as td:
        tmp_root = Path(td)
        for ctrl in SOURCE_CONTROLS:
            spec = next(t for t in TARGETS if t["id"] == ctrl["target_id"])
            hcopy = tmp_root / f"h_{ctrl['name']}"
            shutil.copytree(HARNESS, hcopy)
            ct = hcopy / "Cargo.toml"
            ct_txt = ct.read_text(encoding="utf-8")
            ct_txt = ct_txt.replace('"../../../../', f'"{ROOT.as_posix()}/')
            ct.write_text(ct_txt, encoding="utf-8")

            src_file = hcopy / ctrl["rel_path"]
            txt = src_file.read_text(encoding="utf-8")
            if ctrl["find"] not in txt:
                raise RuntimeError(f"control {ctrl['name']} find snippet missing in {ctrl['rel_path']}")
            txt = txt.replace(ctrl["find"], ctrl["replace"], 1)
            for ef, er in ctrl.get("extra_edits", []):
                if ef not in txt:
                    raise RuntimeError(f"control {ctrl['name']} extra_edit missing: {ef}")
                txt = txt.replace(ef, er)
            src_file.write_text(txt, encoding="utf-8")

            funcs = build_bin(hcopy / "Cargo.toml", shared_target_dir, spec["bin"], spec["cgu"], cargo_home)
            size = spec["end"] - spec["start"]
            target_bytes = read_elf_text_slice(elf_path, spec["start"], size)
            cands = [
                f for f in funcs
                if len(f["body"]) == size and all(tok in f["symbol"] for tok in spec["sym_contains"])
            ]
            if not cands:
                min_diffs = size
                reason = "length_or_symbol_changed"
            else:
                min_diffs = min(
                    len(byte_progress.compare(f["body"], target_bytes, f["relocations"])["non_relocation_difference_offsets"])
                    for f in cands
                )
                reason = "non_reloc_diffs"
            if min_diffs <= 0:
                raise RuntimeError(f"source negative control {ctrl['name']} unexpectedly matched {spec['id']}!")
            results.append({
                "name": ctrl["name"],
                "target_id": spec["id"],
                "rejected": True,
                "reason": reason,
                "min_non_reloc_diffs": int(min_diffs),
            })
    return results


def canonical_relocs(rels: list[dict[str, Any]]) -> list[tuple[int, int, int, int, str]]:
    return [
        (int(r["offset"]), int(r["width"]), int(r["kind"]), int(r["addend"]), str(r.get("relaxation", "")))
        for r in rels
    ]


def write_manifest() -> None:
    files = sorted(
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file()
        and p.name != "MANIFEST.sha256"
        and "__pycache__" not in p.parts
        and not p.name.endswith(".pyc")
    )
    lines = [f"{sha256_file(HERE / rel)}  {rel}" for rel in files]
    (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def check_manifest() -> int:
    manifest = HERE / "MANIFEST.sha256"
    if not manifest.is_file():
        raise RuntimeError("MANIFEST.sha256 missing")
    entries = [
        line.strip().split("  ", 1)
        for line in manifest.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for digest, rel in entries:
        p = HERE / rel
        if not p.is_file():
            raise RuntimeError(f"manifest missing file: {rel}")
        actual = sha256_file(p)
        if actual != digest:
            raise RuntimeError(f"manifest sha256 mismatch for {rel}: {actual} != {digest}")
    return len(entries)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Build and write bodies.bin, records.json, offline.log, MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Run independent second build and assert bit-identity")
    ap.add_argument("--controls", action="store_true", help="Run compiled source negative controls")
    ap.add_argument("--check", action="store_true", help="Verify committed packet and rebuild offline (read-only)")
    args = ap.parse_args()

    elf_path = Path(os.environ["HL_NODE_115"]) if os.environ.get("HL_NODE_115") else NODE115_ELF
    if not elf_path.is_file():
        raise RuntimeError(f"Node #115 ELF not found at {elf_path}")
    if sha256_file(elf_path) != NODE115_SHA256:
        raise RuntimeError("Node #115 ELF SHA-256 mismatch")

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="w9_build_") as td:
        troot = Path(td)
        cargo_home = troot / "empty_cargo_home"
        cargo_home.mkdir()
        t1 = troot / "t1"
        bodies1, recs1 = build_all(HARNESS / "Cargo.toml", t1, cargo_home, elf_path)
        unit_passed, _unit_out = run_rust_unit_tests(HARNESS / "Cargo.toml", t1, cargo_home)
        flip_rejected = run_byte_flip_controls(bodies1, recs1, elf_path)

        double_ok = False
        if args.double_build:
            t2 = troot / "t2"
            bodies2, recs2 = build_all(HARNESS / "Cargo.toml", t2, cargo_home, elf_path)
            if bodies1 != bodies2:
                raise RuntimeError("double-build bodies.bin mismatch")
            if [canonical_relocs(r["relocations"]) for r in recs1] != [canonical_relocs(r["relocations"]) for r in recs2]:
                raise RuntimeError("double-build relocations mismatch")
            double_ok = True

        src_controls: list[dict[str, Any]] = []
        if args.controls:
            src_controls = run_source_controls(elf_path, cargo_home, t1)

    if args.generate:
        (HERE / "bodies.bin").write_bytes(bodies1)
        payload = {
            "packet": "RE-002-i11389-vendor-wave9",
            "target_sha256": NODE115_SHA256,
            "rustc_version": rustc_ver,
            "empty_cargo_home_verified": True,
            "deterministic_double_build": double_ok,
            "total_windows": len(recs1),
            "total_bytes": sum(r["source_length"] for r in recs1),
            "total_raw_equal": sum(r["raw_equal"] for r in recs1),
            "total_relocations": sum(len(r["relocations"]) for r in recs1),
            "bodies_sha256": sha256_bytes(bodies1),
            "rust_unit_tests_passed": unit_passed,
            "byte_flip_controls_rejected": flip_rejected,
            "negative_controls": src_controls,
            "records": recs1,
        }
        (HERE / "records.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        log_lines = [
            "packet=RE-002-i11389-vendor-wave9",
            f"target_sha256={NODE115_SHA256}",
            f"rustc={rustc_ver}",
            "empty_cargo_home=true",
            f"deterministic_double_build={double_ok}",
            f"bodies_sha256={sha256_bytes(bodies1)}",
            f"total_windows={len(recs1)} total_bytes={payload['total_bytes']} total_raw_equal={payload['total_raw_equal']} total_relocations={payload['total_relocations']}",
            f"rust_unit_tests_passed={unit_passed}",
            f"byte_flip_controls_rejected={flip_rejected}",
        ]
        for r in recs1:
            log_lines.append(
                f"  window {r['id']} {hex(r['start'])}..{hex(r['end'])} len={r['source_length']} raw_eq={r['raw_equal']} relocs={len(r['relocations'])} nrd={r['non_relocation_diffs']} qual={r['relocation_qualified']}"
            )
        for nc in src_controls:
            log_lines.append(
                f"  source_control {nc['name']} target={nc['target_id']} rejected={nc['rejected']} reason={nc['reason']} min_diffs={nc['min_non_reloc_diffs']}"
            )
        (HERE / "offline.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        write_manifest()
        print(
            f"GENERATED RE-002-i11389-vendor-wave9: {len(recs1)} FDEs, {payload['total_bytes']} B, "
            f"{payload['total_raw_equal']} B raw-eq, bodies_sha256={payload['bodies_sha256']}"
        )
        return 0

    if args.check:
        n_man = check_manifest()
        committed_bodies = (HERE / "bodies.bin").read_bytes()
        committed = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        if committed_bodies != bodies1:
            raise RuntimeError(
                f"rebuilt bodies.bin mismatch: rebuilt={sha256_bytes(bodies1)} committed={sha256_bytes(committed_bodies)}"
            )
        if len(committed["records"]) != len(recs1):
            raise RuntimeError("record count mismatch")
        for cr, rr in zip(committed["records"], recs1):
            for k in (
                "id",
                "start",
                "end",
                "source_offset",
                "source_length",
                "source_body_sha256",
                "raw_equal",
                "non_relocation_diffs",
                "relocation_qualified",
            ):
                if cr[k] != rr[k]:
                    raise RuntimeError(f"field {k} mismatch on {cr['id']}: {cr[k]} != {rr[k]}")
            if canonical_relocs(cr["relocations"]) != canonical_relocs(rr["relocations"]):
                raise RuntimeError(f"relocations mismatch on {cr['id']}")
        print(
            f"CHECK PASS: RE-002-i11389-vendor-wave9 ({n_man} manifest entries, {len(recs1)} FDEs, "
            f"{len(bodies1)} B, bodies_sha256={sha256_bytes(bodies1)}, {unit_passed} Rust tests, {flip_rejected} byte-flip controls)"
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
