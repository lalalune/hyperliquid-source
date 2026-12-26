#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #3927: Rebuild and verify two uncovered collection-iterator FDEs on node #115.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Windows (+948 B net-new .text, 0 non-reloc diffs, 100% CFI + LSDA match, 0 overlaps):
  1. node115-fp-i3927-l1map-iter-values-collect-5b8daf0  (0x5b8daf0..0x5b8dcee, 510 B, 7 relocs, node-runtime)
  2. node115-fp-i3927-slice-filter-map-collect-5b76970   (0x5b76970..0x5b76b26, 438 B, 5 relocs, foundation)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CASES = (
    {
        "id": "node115-fp-i3927-l1map-iter-values-collect-5b8daf0",
        "component": "node-runtime",
        "symbol_key": "L1MapIter",
        "logical_symbol": "alloc::vec::spec_from_iter_nested::<Vec<[u8; 4]>, Map<L1MapIter<[u8; 20], [u8; 4]>, F>>::from_iter",
        "start": 0x5B8DAF0,
        "end": 0x5B8DCEE,
        "label": "SpecFromIterNested::from_iter collecting [u8; 4] values from L1Map<[u8; 20], [u8; 4]>::iter (0x5b8daf0)",
    },
    {
        "id": "node115-fp-i3927-slice-filter-map-collect-5b76970",
        "component": "foundation",
        "symbol_key": "TwoVar",
        "logical_symbol": "alloc::vec::spec_from_iter_nested::<Vec<TwoVar>, FilterMap<slice::Iter<BigItem>, F>>::from_iter",
        "start": 0x5B76970,
        "end": 0x5B76B26,
        "label": "SpecFromIterNested::from_iter filter_mapping Option<&Opaque> from 0x510-byte slice items into Vec<TwoVar> (0x5b76970)",
    },
)

ALLOWED_RELOC_KINDS = {2, 4, 9, 41, 42}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def uleb128(buf: bytes, idx: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, idx
        shift += 7


def fde_parts(sec: bytes, at: int) -> tuple[bytes, int, int, str]:
    ln, cie = struct.unpack_from("<II", sec, at)
    cie_at = at + 4 - cie
    aug_end = sec.index(b"\x00", cie_at + 9)
    aug = sec[cie_at + 9 : aug_end].decode("ascii")
    aug_len, i = uleb128(sec, at + 16)
    prog = sec[i + aug_len : at + 4 + ln].rstrip(b"\x00")
    return prog, i, aug_len, aug


def parse_elf(blob: bytes):
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = secs[e_shstrndx][4]

    def get_str(tbl: int, idx: int) -> str:
        end = blob.index(b"\x00", tbl + idx)
        return blob[tbl + idx : end].decode("utf-8", "replace")

    named = {get_str(shstr_off, s[0]): (i, s) for i, s in enumerate(secs)}
    return secs, named, get_str


class TargetNode:
    def __init__(self) -> None:
        blob = (ROOT / TARGET_REL).read_bytes()
        require(len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256, "target node #115 digest/size mismatch")
        self.blob = blob
        self.secs, self.named, _ = parse_elf(blob)
        self.load_segs = []
        e_phoff = struct.unpack_from("<Q", blob, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
        for i in range(e_phnum):
            p_type, _, p_off, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", blob, e_phoff + i * e_phentsize)
            if p_type == 1:
                self.load_segs.append((p_vaddr, p_vaddr + p_filesz, p_off))
        _, text_sec = self.named[".text"]
        self.text_va = text_sec[3]
        self.text = blob[text_sec[4] : text_sec[4] + text_sec[5]]
        _, eh_sec = self.named[".eh_frame"]
        self.eh_va = eh_sec[3]
        self.eh = blob[eh_sec[4] : eh_sec[4] + eh_sec[5]]
        self.fdes: dict[int, tuple[int, int]] = {}
        at = 0
        while at + 4 <= len(self.eh):
            ln, = struct.unpack_from("<I", self.eh, at)
            if ln == 0:
                break
            cie, = struct.unpack_from("<I", self.eh, at + 4)
            if cie != 0:
                pc_rel, pc_rng = struct.unpack_from("<ii", self.eh, at + 8)
                va = self.eh_va + at + 8 + pc_rel
                self.fdes[va] = (at, pc_rng)
            at += ln + 4

    def read_va(self, va: int, size: int) -> bytes:
        for lo, hi, off in self.load_segs:
            if lo <= va and va + size <= hi:
                p = off + (va - lo)
                return self.blob[p : p + size]
        raise RuntimeError(f"VA {hex(va)}+{size} outside PT_LOAD")

    def fde_info(self, va: int, lsda_len: int) -> tuple[bytes, bytes, bytes, str]:
        require(va in self.fdes, f"missing FDE at {hex(va)}")
        at, size = self.fdes[va]
        prog, aug_off, aug_len, aug = fde_parts(self.eh, at)
        lsda = b""
        if aug_len:
            rel, = struct.unpack_from("<i", self.eh, aug_off)
            lsda_va = self.eh_va + aug_off + rel
            lsda = self.read_va(lsda_va, lsda_len)
        return self.read_va(va, size), prog, lsda, aug


def find_rustc_195() -> list[str]:
    for cand in (["cargo", "+1.95.0"], ["cargo"]):
        proc = subprocess.run([*cand, "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and "1.95.0" in proc.stdout:
            return cand
    raise RuntimeError("cargo/rustc 1.95.0 not found")


def clean_env(cargo_home: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def build_and_extract(harness_dir: pathlib.Path, lock_mode: bool = True) -> dict[str, dict]:
    cargo = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="nriw1-build-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "rustc",
            "--release",
            "--offline",
            *(["--locked"] if lock_mode else []),
            "--manifest-path",
            str(harness_dir / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
            "--",
            "-Csave-temps",
            "-Csymbol-mangling-version=v0",
            "-Clinker=true",
        ]
        proc = subprocess.run(cmd, cwd=ROOT, env=clean_env(cargo_home), capture_output=True, text=True, check=False)
        require(proc.returncode == 0, f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

        found: dict[str, dict] = {}
        objs = sorted(glob.glob(str(target_dir / "release/deps/node_runtime_iter_wave1*.node_runtime_iter_wave1*.rcgu.o")))
        require(len(objs) > 0, "no compiled .rcgu.o objects produced")
        for obj in objs:
            blob = pathlib.Path(obj).read_bytes()
            secs, named, get_str = parse_elf(blob)
            if ".symtab" not in named:
                continue
            _, symsec = named[".symtab"]
            str_off = secs[symsec[6]][4]
            syms = []
            for pos in range(symsec[4], symsec[4] + symsec[5], symsec[9]):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", blob, pos)
                syms.append((get_str(str_off, st_name), st_info & 0xF, st_shndx, st_value, st_size))

            rela_by_target: dict[int, list[tuple[int, int, int, tuple]]] = {}
            for s in secs:
                if s[1] == 4:
                    rows = []
                    for rpos in range(s[4], s[4] + s[5], s[9]):
                        r_off, r_info, r_addend = struct.unpack_from("<QQq", blob, rpos)
                        rows.append((r_off, r_info & 0xFFFFFFFF, r_addend, syms[r_info >> 32]))
                    rela_by_target[s[7]] = rows

            unwind: dict[tuple[int, int], tuple[bytes, tuple[int, int] | None, str]] = {}
            if ".eh_frame" in named:
                eh_idx, eh_sec = named[".eh_frame"]
                eh_data = blob[eh_sec[4] : eh_sec[4] + eh_sec[5]]
                eh_rels = {r_off: (r_add, r_sym) for r_off, _, r_add, r_sym in rela_by_target.get(eh_idx, [])}
                at = 0
                while at + 4 <= len(eh_data):
                    ln, = struct.unpack_from("<I", eh_data, at)
                    if ln == 0:
                        break
                    cie, = struct.unpack_from("<I", eh_data, at + 4)
                    if cie != 0:
                        add, sy = eh_rels[at + 8]
                        prog, aug_off, aug_len, aug = fde_parts(eh_data, at)
                        ld = None
                        if aug_len:
                            la, ls = eh_rels[aug_off]
                            ld = (ls[2], ls[3] + la)
                        unwind[(sy[2], sy[3] + add)] = (prog, ld, aug)
                    at += ln + 4
            lsda_locs = sorted(ld for _, ld, _ in unwind.values() if ld is not None)

            for name, st_type, st_shndx, st_value, st_size in syms:
                if st_type != 2 or st_size == 0 or st_shndx >= len(secs):
                    continue
                if "spec_from_iter_nested" not in name or "from_iter" not in name:
                    continue
                for case in CASES:
                    key = case["symbol_key"]
                    if f"{len(key)}{key}" in name:
                        sec = secs[st_shndx]
                        body = blob[sec[4] + st_value : sec[4] + st_value + st_size]
                        relocs = []
                        for r_off, kind, r_addend, _ in sorted(rela_by_target.get(st_shndx, []), key=lambda x: x[0]):
                            if st_value <= r_off < st_value + st_size:
                                require(kind in ALLOWED_RELOC_KINDS, f"unexpected reloc kind {kind} in {key}")
                                relocs.append(
                                    {
                                        "offset": int(r_off - st_value),
                                        "width": 4,
                                        "kind": int(kind),
                                        "addend": int(r_addend),
                                    }
                                )
                        prog, ld, aug = unwind[(st_shndx, st_value)]
                        lsda_bytes = b""
                        if ld is not None:
                            lsec = secs[ld[0]]
                            ldata = blob[lsec[4] : lsec[4] + lsec[5]]
                            nxt = [x[1] for x in lsda_locs if x[0] == ld[0] and x[1] > ld[1]]
                            lsda_bytes = ldata[ld[1] : min(nxt or [len(ldata)])]
                        require(key not in found, f"duplicate symbol match for {key}")
                        found[key] = {
                            "body": body,
                            "relocations": relocs,
                            "cfi": prog,
                            "lsda": lsda_bytes,
                            "augmentation": aug,
                        }
        for case in CASES:
            require(case["symbol_key"] in found, f"missing compiled function {case['symbol_key']}")
        return found


def run_rust_tests() -> str:
    cargo = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="nriw1-test-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "test",
            "--offline",
            "--locked",
            "--bin",
            "node_runtime_iter_wave1",
            "--manifest-path",
            str(HERE / "harness/Cargo.toml"),
            "--target-dir",
            str(target_dir),
        ]
        proc = subprocess.run(cmd, cwd=ROOT, env=clean_env(cargo_home), capture_output=True, text=True, check=False)
        require(proc.returncode == 0, f"cargo test failed:\n{proc.stdout}\n{proc.stderr}")
        require("3 passed; 0 failed" in proc.stdout, f"unexpected cargo test output:\n{proc.stdout}")
        return "3 passed; 0 failed"


def compare_records(extracted: dict[str, dict], node: TargetNode) -> tuple[bytes, dict]:
    bodies = bytearray()
    records = []
    for case in CASES:
        va = case["start"]
        end = case["end"]
        want_len = end - va
        item = extracted[case["symbol_key"]]
        body = item["body"]
        relocs = item["relocations"]
        tbody, tcfi, tlsda, taug = node.fde_info(va, len(item["lsda"]))
        require(len(tbody) == want_len, f"{case['id']}: node FDE size {len(tbody)} != {want_len}")
        require(len(body) == want_len, f"{case['id']}: length {len(body)} != {want_len}")
        cmp = byte_progress.compare(body, tbody, relocs)
        require(
            cmp["relocation_qualified"] and len(cmp["non_relocation_difference_offsets"]) == 0,
            f"{case['id']}: non-reloc diffs {cmp['non_relocation_difference_offsets'][:10]}",
        )
        require((tcfi, taug) == (item["cfi"], item["augmentation"]), f"{case['id']}: CFI/augmentation mismatch")
        require(tlsda == item["lsda"], f"{case['id']}: LSDA mismatch")
        src_off = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": case["id"],
                "component": case["component"],
                "label": case["label"],
                "target": "node115",
                "start": va,
                "end": end,
                "target_start": hex(va),
                "target_end": hex(end),
                "bytes": want_len,
                "source_offset": src_off,
                "symbol": case["logical_symbol"],
                "body_sha256": sha256_bytes(body),
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tbody),
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "non_reloc_diff_bytes": len(cmp["non_relocation_difference_offsets"]),
                "relocation_qualified": cmp["relocation_qualified"],
                "augmentation": item["augmentation"],
                "cfi_sha256": sha256_bytes(item["cfi"]),
                "lsda_bytes": len(item["lsda"]),
                "lsda_sha256": sha256_bytes(item["lsda"]),
                "relocations": relocs,
            }
        )
    bodies_bytes = bytes(bodies)
    doc = {
        "schema_version": 1,
        "target_rel": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "bodies_bytes": len(bodies_bytes),
        "total_windows": len(records),
        "total_bytes": sum(r["bytes"] for r in records),
        "total_raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "total_relocations": sum(len(r["relocations"]) for r in records),
        "records": records,
    }
    return bodies_bytes, doc


def run_binary_negative_controls(bodies: bytes, doc: dict, node: TargetNode) -> int:
    rejected = 0
    for rec in doc["records"]:
        va, end = rec["start"], rec["end"]
        tbody = node.read_va(va, end - va)
        body = bodies[rec["source_offset"] : rec["source_offset"] + rec["bytes"]]
        rel_set = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + r["width"])}
        non_rel = [i for i in range(len(body)) if i not in rel_set]
        for idx in (non_rel[0], non_rel[len(non_rel) // 2]):
            mut = bytearray(body)
            mut[idx] ^= 0xFF
            res = byte_progress.compare(bytes(mut), tbody, rec["relocations"])
            require(not res["relocation_qualified"], f"binary mutation at {rec['id']}+{idx} was not rejected")
            rejected += 1
    return rejected


def run_source_negative_controls(node: TargetNode) -> int:
    rejected = 0
    mutations = (
        (
            "swap_l1map_iter_variants",
            "enum L1MapIterInner<'a, K, V> {\n    Small(vec_deque::Iter<'a, (K, V)>),\n    Large(btree_map::Iter<'a, K, V>),\n}",
            "enum L1MapIterInner<'a, K, V> {\n    Large(btree_map::Iter<'a, K, V>),\n    Small(vec_deque::Iter<'a, (K, V)>),\n}",
        ),
        (
            "shift_bigitem_field_offset",
            "pub head: [u64; 10],",
            "pub head: [u64; 9],",
        ),
    )
    for label, old, new in mutations:
        with tempfile.TemporaryDirectory(prefix=f"nriw1-neg-{label}-") as td:
            hcopy = pathlib.Path(td) / "harness"
            shutil.copytree(HERE / "harness", hcopy)
            vendor_abs = str(ROOT / "src")
            toml = (hcopy / "Cargo.toml").read_text(encoding="utf-8")
            (hcopy / "Cargo.toml").write_text(toml.replace("../../../../src", vendor_abs), encoding="utf-8")
            src_path = hcopy / "src/main.rs"
            src = src_path.read_text(encoding="utf-8")
            require(old in src, f"source negative control {label}: missing pattern {old!r}")
            src_path.write_text(src.replace(old, new, 1), encoding="utf-8")
            ext = build_and_extract(hcopy, lock_mode=False)
            failed = False
            try:
                compare_records(ext, node)
            except RuntimeError:
                failed = True
            require(failed, f"source negative control {label} was not rejected")
            rejected += 1
    return rejected


def write_manifest() -> None:
    tracked = sorted(
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    lines = [f"{sha256_bytes((HERE / rel).read_bytes())}  {rel}\n" for rel in tracked]
    (HERE / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def check_manifest() -> int:
    manifest = HERE / "MANIFEST.sha256"
    require(manifest.is_file(), "missing MANIFEST.sha256")
    listed = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        require(len(parts) == 2, f"Malformed MANIFEST.sha256 line: {line}")
        digest, rel = parts
        require(rel not in listed, f"Duplicate MANIFEST.sha256 entry: {rel}")
        listed[rel] = digest
    packet_files = {
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    require(set(listed) == packet_files,
            f"MANIFEST.sha256 file set mismatch: listed {sorted(listed)}, packet {sorted(packet_files)}")
    for rel, digest in listed.items():
        got = sha256_bytes((HERE / rel).read_bytes())
        require(got == digest, f"MANIFEST mismatch for {rel}: {got} != {digest}")
    return len(listed)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generate", action="store_true", help="rebuild from Rust harness and write pinned packet files")
    ap.add_argument("--check", action="store_true", help="verify pinned packet files against live node #115 and rebuild")
    ap.add_argument("--double-build", action="store_true", help="verify bit-identical determinism across two clean builds")
    ap.add_argument("--controls", action="store_true", help="run source and binary negative controls")
    args = ap.parse_args()
    if not (args.generate or args.check):
        args.check = True

    node = TargetNode()

    if args.generate:
        ext1 = build_and_extract(HERE / "harness", lock_mode=True)
        bodies1, doc1 = compare_records(ext1, node)
        ext2 = build_and_extract(HERE / "harness", lock_mode=True)
        bodies2, doc2 = compare_records(ext2, node)
        require(bodies1 == bodies2 and doc1 == doc2, "non-deterministic double-build")
        test_summary = run_rust_tests()
        bin_neg = run_binary_negative_controls(bodies1, doc1, node)
        src_neg = run_source_negative_controls(node)
        (HERE / "bodies.bin").write_bytes(bodies1)
        (HERE / "records.json").write_text(json.dumps(doc1, indent=2) + "\n", encoding="utf-8")
        log_lines = [
            f"target: {TARGET_REL} ({TARGET_SIZE} B, sha256={TARGET_SHA256})",
            f"windows: {doc1['total_windows']} ({doc1['total_bytes']} B, {doc1['total_raw_equal_bytes']} B raw-equal, {doc1['total_relocations']} relocs, 0 non-reloc diffs)",
            f"bodies_sha256: {doc1['bodies_sha256']}",
            f"double_build: BIT-IDENTICAL",
            f"cfi_and_lsda: 2/2 EXACT",
            f"rust_unit_tests: {test_summary}",
            f"negative_controls: binary={bin_neg} rejected, source={src_neg} rejected",
        ]
        for r in doc1["records"]:
            log_lines.append(
                f"  - {r['id']}: {r['target_start']}..{r['target_end']} ({r['bytes']} B, raw_equal={r['raw_equal_bytes']}, relocs={len(r['relocations'])}, lsda={r['lsda_bytes']} B, sha256={r['body_sha256']})"
            )
        (HERE / "offline.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        write_manifest()
        print("\n".join(log_lines))
        return 0

    pinned_bodies = (HERE / "bodies.bin").read_bytes()
    pinned_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    require(sha256_bytes(pinned_bodies) == pinned_doc["bodies_sha256"], "bodies.bin sha256 mismatch")

    ext1 = build_and_extract(HERE / "harness", lock_mode=True)
    bodies1, doc1 = compare_records(ext1, node)
    require(bodies1 == pinned_bodies, "rebuilt bodies.bin differs from pinned bodies.bin")
    require(doc1 == pinned_doc, "rebuilt records.json differs from pinned records.json")

    if args.double_build:
        ext2 = build_and_extract(HERE / "harness", lock_mode=True)
        bodies2, doc2 = compare_records(ext2, node)
        require(bodies2 == bodies1 and doc2 == doc1, "double-build non-determinism detected")

    test_summary = run_rust_tests()
    manifest_count = check_manifest()
    bin_neg = run_binary_negative_controls(pinned_bodies, pinned_doc, node) if args.controls else 0
    src_neg = run_source_negative_controls(node) if args.controls else 0
    print(
        f"PASS windows={doc1['total_windows']} bytes={doc1['total_bytes']} "
        f"raw_equal={doc1['total_raw_equal_bytes']} relocs={doc1['total_relocations']} "
        f"cfi_lsda=EXACT manifest={manifest_count} rust_tests=({test_summary}) "
        f"controls=(bin:{bin_neg},src:{src_neg})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
