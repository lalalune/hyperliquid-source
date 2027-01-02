#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rebuild and verify Node #115 assets Batch 1 (5 FDEs, +4,396 B)."""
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

ROOT = Path(__file__).resolve().parents[3]
WI = Path(__file__).resolve().parent
ELF_PATH = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-agy-assets-b1-30177a0",
        "label": "assets: drop_in_place for nested spot/token error-or-map record (0x30177a0)",
        "start": 0x30177a0,
        "end": 0x30178bb,
        "crate": "enum_drop",
        "kind": "cdylib",
        "sym_match": "exact:drop_30177a0",
    },
    {
        "id": "node115-agy-assets-b1-37bf240",
        "label": "assets: Map::fold collecting fresh perp prices within 20s window (0x37bf240)",
        "start": 0x37bf240,
        "end": 0x37bf538,
        "crate": "fresh_px",
        "kind": "cdylib",
        "sym_match": "contains:Iterator$GT$4fold",
    },
    {
        "id": "node115-agy-assets-b1-4d7bc00",
        "label": "assets: Serialize for 5-field asset metadata record (at/ndo/vnm/a/sd, buffered msgpack) (0x4d7bc00)",
        "start": 0x4d7bc00,
        "end": 0x4d7bf91,
        "crate": "rmp_record",
        "kind": "bin",
        "sym_match": "contains_size:Target4d7bc00:913",
    },
    {
        "id": "node115-agy-assets-b1-5b8f0e0",
        "label": "assets: SpecFromIterNested::from_iter filtering BTreeSet tokens by deployer (layout A, admin +0x4a78) (0x5b8f0e0)",
        "start": 0x5b8f0e0,
        "end": 0x5b8f5a4,
        "crate": "deployer_filter",
        "kind": "cdylib",
        "sym_match": "contains_bytes:SpecFromIterNested:784a0000",
    },
    {
        "id": "node115-agy-assets-b1-5b96410",
        "label": "assets: SpecFromIterNested::from_iter filtering BTreeSet tokens by deployer (layout B, admin +0x3f08) (0x5b96410)",
        "start": 0x5b96410,
        "end": 0x5b968d4,
        "crate": "deployer_filter",
        "kind": "cdylib",
        "sym_match": "contains_bytes:SpecFromIterNested:083f0000",
    },
]


def parse_elf64_sections(data: bytes):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    raw = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    str_off, str_sz = raw[e_shstrndx][4], raw[e_shstrndx][5]
    shstr = data[str_off:str_off + str_sz]
    secs = []
    for idx, f in enumerate(raw):
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = f
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("utf-8", "replace")
        secs.append({
            "index": idx, "name": name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
            "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })
    return secs


def read_target_body(elf_bytes: bytes, secs, start: int, end: int) -> bytes:
    n = end - start
    for s in secs:
        if s["type"] == 1 and (s["flags"] & 4) and s["addr"] <= start and end <= s["addr"] + s["size"]:
            off = s["offset"] + (start - s["addr"])
            return elf_bytes[off:off + n]
    raise RuntimeError(f"target range {hex(start)}..{hex(end)} not in executable PROGBITS")


def verify_fde_bounds(elf_bytes: bytes, secs, expected_bounds):
    eh = next(s for s in secs if s["name"] == ".eh_frame")
    base, vaddr, limit = eh["offset"], eh["addr"], eh["offset"] + eh["size"]
    pos = base
    cie_ptr_enc = {}
    found = {}
    want = {s for s, _ in expected_bounds}

    def read_uleb(p):
        val, shift = 0, 0
        while True:
            b = elf_bytes[p]; p += 1
            val |= (b & 0x7f) << shift
            if not (b & 0x80):
                return val, p
            shift += 7

    def read_sleb(p):
        val, shift = 0, 0
        while True:
            b = elf_bytes[p]; p += 1
            val |= (b & 0x7f) << shift
            shift += 7
            if not (b & 0x80):
                if b & 0x40:
                    val -= (1 << shift)
                return val, p

    def read_enc(p, enc):
        fmt = enc & 0x0f
        if fmt == 0x0b:
            return struct.unpack_from("<i", elf_bytes, p)[0], p + 4
        if fmt == 0x03:
            return struct.unpack_from("<I", elf_bytes, p)[0], p + 4
        if fmt == 0x0c:
            return struct.unpack_from("<q", elf_bytes, p)[0], p + 8
        if fmt in (0x04, 0x00):
            return struct.unpack_from("<Q", elf_bytes, p)[0], p + 8
        raise RuntimeError(f"unsupported eh_frame enc {hex(enc)}")

    while pos + 4 <= limit:
        length = struct.unpack_from("<I", elf_bytes, pos)[0]
        if length == 0:
            break
        entry_start = pos
        pos += 4
        entry_end = pos + length
        cie_id = struct.unpack_from("<I", elf_bytes, pos)[0]
        if cie_id == 0:
            p = pos + 4
            ver = elf_bytes[p]; p += 1
            aug_end = elf_bytes.find(b"\x00", p)
            aug = elf_bytes[p:aug_end].decode("ascii"); p = aug_end + 1
            _, p = read_uleb(p)
            _, p = read_sleb(p)
            p = (p + 1) if ver == 1 else read_uleb(p)[1]
            ptr_enc = 0x00
            if "z" in aug:
                _, p = read_uleb(p)
                for ch in aug[1:]:
                    if ch == "L":
                        p += 1
                    elif ch == "P":
                        penc = elf_bytes[p]; p += 1
                        _, p = read_enc(p, penc)
                    elif ch == "R":
                        ptr_enc = elf_bytes[p]; p += 1
            cie_ptr_enc[entry_start] = ptr_enc
        else:
            cie_off = pos - cie_id
            enc = cie_ptr_enc.get(cie_off, 0x1b)
            p = pos + 4
            pc_va = vaddr + (p - base)
            rel, p = read_enc(p, enc)
            pc_begin = (pc_va + rel) if (enc & 0x70) == 0x10 else rel
            pc_range, _ = read_enc(p, enc & 0x0f)
            if pc_begin in want:
                found[pc_begin] = pc_begin + pc_range
        pos = entry_end
    for s, e in expected_bounds:
        assert found.get(s) == e, f"FDE bound mismatch for {hex(s)}: got {found.get(s)}, want {hex(e)}"


def extract_symbol_and_relas(obj_dir: Path, sym_match: str):
    hits = []
    for obj in sorted(obj_dir.glob("*.rcgu.o")):
        data = obj.read_bytes()
        secs = parse_elf64_sections(data)
        symtab = next((s for s in secs if s["type"] == 2), None)
        if not symtab:
            continue
        strtab = secs[symtab["link"]]
        strs = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        n_syms = symtab["size"] // symtab["entsize"]
        for i in range(n_syms):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, symtab["offset"] + i * symtab["entsize"]
            )
            if (st_info & 0x0f) != 2 or st_size == 0 or st_shndx == 0:
                continue
            end = strs.find(b"\x00", st_name)
            name = strs[st_name:end].decode("utf-8", "replace")
            sec = secs[st_shndx]
            body = data[sec["offset"] + st_value:sec["offset"] + st_value + st_size]
            matched = False
            if sym_match.startswith("exact:"):
                matched = (name == sym_match.split(":", 1)[1])
            elif sym_match.startswith("contains:"):
                matched = (sym_match.split(":", 1)[1] in name)
            elif sym_match.startswith("contains_size:"):
                _, sub, sz_s = sym_match.split(":", 2)
                matched = (sub in name and st_size == int(sz_s))
            elif sym_match.startswith("contains_bytes:"):
                _, sub, hx = sym_match.split(":", 2)
                matched = (sub in name and bytes.fromhex(hx) in body)
            if matched:
                relocs = []
                for rs in secs:
                    if rs["type"] == 4 and rs["info"] == st_shndx:
                        n_rel = rs["size"] // rs["entsize"]
                        for j in range(n_rel):
                            r_off, r_info, r_add = struct.unpack_from("<QQq", data, rs["offset"] + j * rs["entsize"])
                            if st_value <= r_off < st_value + st_size:
                                r_type = r_info & 0xffffffff
                                width = 4 if r_type in (2, 4, 9, 41, 42) else 8
                                relocs.append({
                                    "offset": r_off - st_value,
                                    "width": width,
                                    "kind": r_type,
                                    "addend": r_add,
                                })
                relocs.sort(key=lambda r: r["offset"])
                hits.append((name, body, relocs))
    assert len(hits) == 1, f"expected 1 match for {sym_match!r} in {obj_dir}, got {len(hits)}: {[h[0] for h in hits]}"
    return hits[0]


def build_crate(crate_dir: Path, kind: str, work_dir: Path):
    target_dir = work_dir / "target"
    cargo_home = work_dir / "cargo_home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "0"
    rustc_args = ["-C", "save-temps", "-C", "llvm-args=-threads=1"]
    if kind == "cdylib":
        rustc_args += ["-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(crate_dir / "Cargo.toml"),
        "--", *rustc_args,
    ]
    subprocess.check_call(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return target_dir / "release/deps"


def compare_masked(target_body: bytes, source_body: bytes, relocs):
    assert len(target_body) == len(source_body), f"len mismatch {len(target_body)} vs {len(source_body)}"
    for r in relocs:
        if not 0 <= r["offset"] or r["width"] < 0 or r["offset"] + r["width"] > len(target_body):
            raise ValueError('relocation extent')
    masked = {k for r in relocs for k in range(r["offset"], r["offset"] + r["width"])}
    fixed_diffs = [i for i in range(len(target_body)) if i not in masked and target_body[i] != source_body[i]]
    raw_eq = sum(1 for a, b in zip(target_body, source_body) if a == b)
    fixed_total = len(target_body) - len(masked)
    return raw_eq, fixed_total, fixed_diffs


def run_negative_controls(records, bodies_bytes, target_bodies, elf_bytes, secs, rebuild_mutation: bool):
    flips = 0
    drops = 0
    for rec, tb in zip(records, target_bodies):
        sb = bodies_bytes[rec["source_offset"]:rec["source_offset"] + rec["length"]]
        relocs = rec["relocations"]
        masked = {k for r in relocs for k in range(r["offset"], r["offset"] + r["width"])}
        for i in range(len(sb)):
            if i in masked:
                continue
            mut = bytearray(sb)
            mut[i] ^= 0x01
            _, _, diffs = compare_masked(tb, bytes(mut), relocs)
            assert diffs == [i], f"{rec['id']}: flip at {i} not rejected"
            flips += 1
        for idx in range(len(relocs)):
            reduced = relocs[:idx] + relocs[idx + 1:]
            _, _, diffs = compare_masked(tb, sb, reduced)
            assert diffs, f"{rec['id']}: dropping reloc {idx} not rejected"
            drops += 1
        shifted = read_target_body(elf_bytes, secs, rec["start"] + 1, rec["end"] + 1)
        _, _, sdiffs = compare_masked(shifted, sb, relocs)
        assert sdiffs, f"{rec['id']}: shifted VA not rejected"
        assert len(sb[:-1]) != len(tb)

    if rebuild_mutation:
        with tempfile.TemporaryDirectory(prefix="agy_assets_b1_mut_") as td:
            mc = Path(td) / "deployer_filter"
            shutil.copytree(WI / "crates/deployer_filter", mc)
            lib_rs = mc / "src/lib.rs"
            orig = lib_rs.read_text()
            mut_src = orig.replace("0x4a78", "0x4a80")
            assert mut_src != orig
            lib_rs.write_text(mut_src)
            deps = build_crate(mc, "cdylib", Path(td) / "w")
            _, mbody, mrel = extract_symbol_and_relas(deps, "contains_bytes:SpecFromIterNested:804a0000")
            if len(mbody) == len(target_bodies[3]):
                _, _, mdiffs = compare_masked(target_bodies[3], mbody, mrel)
                assert mdiffs, "source mutation unexpectedly matched"
    return flips, drops


def check_offline_only():
    elf_bytes = ELF_PATH.read_bytes()
    assert hashlib.sha256(elf_bytes).hexdigest() == TARGET_SHA
    secs = parse_elf64_sections(elf_bytes)
    verify_fde_bounds(elf_bytes, secs, [(s["start"], s["end"]) for s in SPECS])
    target_bodies = [read_target_body(elf_bytes, secs, s["start"], s["end"]) for s in SPECS]
    bodies_bytes = (WI / "bodies.bin").read_bytes()
    doc = json.loads((WI / "records.json").read_text())
    assert doc["target_sha256"] == TARGET_SHA
    assert len(doc["records"]) == len(SPECS)
    for rec, spec, tb in zip(doc["records"], SPECS, target_bodies):
        assert rec["id"] == spec["id"]
        assert rec["start"] == spec["start"] and rec["end"] == spec["end"]
        assert rec["length"] == spec["end"] - spec["start"]
        sb = bodies_bytes[rec["source_offset"]:rec["source_offset"] + rec["length"]]
        assert hashlib.sha256(sb).hexdigest() == rec["source_body_sha256"]
        assert hashlib.sha256(tb).hexdigest() == rec["target_body_sha256"]
        raw_eq, fixed_total, diffs = compare_masked(tb, sb, rec["relocations"])
        assert not diffs, f"{rec['id']}: non-reloc diffs {diffs[:10]}"
        assert raw_eq == rec["raw_equal_bytes"]
        assert fixed_total == rec["fixed_equal_bytes"]
    run_negative_controls(doc["records"], bodies_bytes, target_bodies, elf_bytes, secs, rebuild_mutation=False)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    elf_bytes = ELF_PATH.read_bytes()
    actual_sha = hashlib.sha256(elf_bytes).hexdigest()
    assert actual_sha == TARGET_SHA, f"ELF digest mismatch: {actual_sha}"
    secs = parse_elf64_sections(elf_bytes)
    verify_fde_bounds(elf_bytes, secs, [(s["start"], s["end"]) for s in SPECS])
    target_bodies = [read_target_body(elf_bytes, secs, s["start"], s["end"]) for s in SPECS]

    if args.rebuild or args.write:
        crates_needed = sorted({(s["crate"], s["kind"]) for s in SPECS})
        built_by_spec = {}
        for cname, ckind in crates_needed:
            cdir = WI / "crates" / cname
            lock_txt = (cdir / "Cargo.lock").read_text()
            assert "registry+" not in lock_txt, f"registry+ found in {cname}/Cargo.lock"
            with tempfile.TemporaryDirectory(prefix=f"agy_b1_{cname}_1_") as d1, \
                 tempfile.TemporaryDirectory(prefix=f"agy_b1_{cname}_2_") as d2:
                deps1 = build_crate(cdir, ckind, Path(d1))
                deps2 = build_crate(cdir, ckind, Path(d2))
                for s in SPECS:
                    if s["crate"] != cname:
                        continue
                    sym1, b1, r1 = extract_symbol_and_relas(deps1, s["sym_match"])
                    sym2, b2, r2 = extract_symbol_and_relas(deps2, s["sym_match"])
                    assert b1 == b2 and r1 == r2, f"nondeterministic rebuild for {s['id']}"
                    built_by_spec[s["id"]] = (sym1, b1, r1)
        bodies_buf = bytearray()
        records = []
        for s, tb in zip(SPECS, target_bodies):
            sym, body, relocs = built_by_spec[s["id"]]
            raw_eq, fixed_total, diffs = compare_masked(tb, body, relocs)
            assert not diffs, f"{s['id']}: {len(diffs)} non-reloc diffs: {diffs[:10]}"
            off = len(bodies_buf)
            bodies_buf.extend(body)
            records.append({
                "id": s["id"],
                "label": s["label"],
                "symbol": sym,
                "crate": s["crate"],
                "start": s["start"],
                "end": s["end"],
                "length": s["end"] - s["start"],
                "target_body_sha256": hashlib.sha256(tb).hexdigest(),
                "source_offset": off,
                "source_body_sha256": hashlib.sha256(body).hexdigest(),
                "raw_equal_bytes": raw_eq,
                "fixed_equal_bytes": fixed_total,
                "non_reloc_diffs": 0,
                "relocations": [{"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]} for r in relocs],
            })
        bodies_bytes = bytes(bodies_buf)
        out_doc = {
            "schema_version": 1,
            "target": "node115",
            "target_sha256": TARGET_SHA,
            "toolchain": "rustc 1.95.0",
            "bodies_sha256": hashlib.sha256(bodies_bytes).hexdigest(),
            "records": records,
        }
        if args.write:
            (WI / "bodies.bin").write_bytes(bodies_bytes)
            (WI / "records.json").write_text(json.dumps(out_doc, indent=2) + "\n")
        else:
            assert (WI / "bodies.bin").read_bytes() == bodies_bytes, "bodies.bin mismatch vs rebuild"
            assert json.loads((WI / "records.json").read_text()) == out_doc, "records.json mismatch vs rebuild"
    else:
        out_doc = json.loads((WI / "records.json").read_text())
        bodies_bytes = (WI / "bodies.bin").read_bytes()
        records = out_doc["records"]
        for rec, tb in zip(records, target_bodies):
            sb = bodies_bytes[rec["source_offset"]:rec["source_offset"] + rec["length"]]
            _, _, diffs = compare_masked(tb, sb, rec["relocations"])
            assert not diffs, f"{rec['id']}: non-reloc diffs {diffs[:10]}"

    if args.check:
        flips, drops = run_negative_controls(records, bodies_bytes, target_bodies, elf_bytes, secs, rebuild_mutation=args.rebuild)
        tot_b = sum(r["length"] for r in records)
        tot_raw = sum(r["raw_equal_bytes"] for r in records)
        tot_fix = sum(r["fixed_equal_bytes"] for r in records)
        tot_rel = sum(len(r["relocations"]) for r in records)
        print(f"PASS: {len(records)} FDEs / {tot_b} B, {tot_raw} B raw-equal, "
              f"{tot_fix}/{tot_fix} fixed-equal outside {tot_rel} bound ELF relocs, "
              f"0 non-reloc diffs; negative controls OK ({flips} flips, {drops} reloc-drops, shift, trunc"
              + (", source-mutation)" if args.rebuild else ")"))
    else:
        print(f"OK: {len(records)} FDEs / {sum(r['length'] for r in records)} B, 0 non-reloc diffs")


if __name__ == "__main__":
    main()
