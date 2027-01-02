#!/usr/bin/env python3
"""Offline rebuild and verification for RE-001-node115-agy-l1shared-batch1.

Rebuilds five complete node #115 .eh_frame FDEs owned by l1-shared:
  - 0x3dd47d0..0x3dd4b12 (834 B): Vec<&()>::from_iter (L1Map 10-key collector, 40 B row stride; sole caller 0x368eeb0)
  - 0x5b86f80..0x5b872c2 (834 B): Vec<&K>::from_iter (L1Map 10-key collector, 272 B row stride)
  - 0x3dbb3a0..0x3dbb6af (783 B): Vec<&Address>::from_iter (L1Map 10-key collector, 64 B row stride; caller 0x368fa30)
  - 0x4194c60..0x4194e50 (496 B): rmp_serde Serializer<Vec<u8>, StructMapConfig>::collect_seq (L1Map<NoVoter, ()>; sole caller 0x367aca0)
  - 0x412c4c0..0x412c6b9 (505 B): rmp_serde Serializer<&mut BufWriter<File>, StructMapConfig>::collect_seq (L1Map<NoVoter, ()>)

The captured node #115 ELF is read as data only and never executed.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    {
        "id": "node115-agy-l1shared-collect-3dd47d0",
        "probe": "probe_collect",
        "caller_sym": "a3dd47d0",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x3dd47d0,
        "end": 0x3dd4b12,
        "label": "l1-shared: alloc Vec<&()>::from_iter over L1Map::iter().take(10) (40-byte compact row stride; sole caller 0x368eeb0 RawSignatureTracker::add) (0x3dd47d0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-5b86f80",
        "probe": "probe_collect",
        "caller_sym": "a5b86f80",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x5b86f80,
        "end": 0x5b872c2,
        "label": "l1-shared: alloc Vec<&K>::from_iter over L1Map::iter().take(10) (272-byte compact row stride; stand-in 232-byte key layout witness) (0x5b86f80)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-3dbb3a0",
        "probe": "probe_collect",
        "caller_sym": "a3dbb3a0",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x3dbb3a0,
        "end": 0x3dbb6af,
        "label": "l1-shared: alloc Vec<&Address>::from_iter over L1Map::iter().take(10) (64-byte compact row stride; caller 0x368fa30 RawSignatureTracker::add) (0x3dbb3a0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-seq-4194c60",
        "probe": "probe_cseq",
        "caller_sym": "ser_owned",
        "callee_hint": "collect_seq",
        "component": "l1-shared",
        "dependency": "vendored-crates",
        "start": 0x4194c60,
        "end": 0x4194e50,
        "label": "l1-shared: <&mut rmp_serde::encode::Serializer<Vec<u8>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (sole caller 0x367aca0 ValueState<B32, NoVoter, ()>::serialize) (0x4194c60)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_cseq (vendored rmp 0.8.14 / rmp-serde 1.3.0 / serde 1.0.229, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-seq-412c4c0",
        "probe": "probe_cseq",
        "caller_sym": "ser_bufw",
        "callee_hint": "collect_seq",
        "component": "l1-shared",
        "dependency": "vendored-crates",
        "start": 0x412c4c0,
        "end": 0x412c6b9,
        "label": "l1-shared: <&mut rmp_serde::encode::Serializer<&mut BufWriter<File>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (0x412c4c0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_cseq (vendored rmp 0.8.14 / rmp-serde 1.3.0 / serde 1.0.229, 0 crates.io deps)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf(buf: bytes):
    if not (buf[:4] == b"\x7fELF" and buf[4] == 2 and buf[5] == 1):
        raise AssertionError("not ELF64 LE")
    e_shoff, = struct.unpack_from("<Q", buf, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", buf, off)
        raw_secs.append(fields)
    shstr_off = raw_secs[e_shstrndx][4]
    sections = {}
    for idx, f in enumerate(raw_secs):
        end = buf.index(b"\x00", shstr_off + f[0])
        name = buf[shstr_off + f[0]:end].decode()
        sections[name] = {
            "index": idx,
            "type": f[1],
            "flags": f[2],
            "addr": f[3],
            "offset": f[4],
            "size": f[5],
            "link": f[6],
            "info": f[7],
            "entsize": f[9],
        }
    return sections, raw_secs


def read_va(buf: bytes, sections: dict, va: int, size: int) -> bytes:
    for s in sections.values():
        if s["addr"] and s["type"] != 8 and s["addr"] <= va and va + size <= s["addr"] + s["size"]:
            o = s["offset"] + (va - s["addr"])
            return buf[o:o + size]
    raise KeyError(f"unmapped VA 0x{va:x}..0x{va+size:x}")


def parse_rela(buf: bytes, sections: dict, raw_secs: list, sec_name: str):
    sec = sections[sec_name]
    sym_sec = raw_secs[sec["link"]]
    str_sec = raw_secs[sym_sec[6]]
    str_off = str_sec[4]
    sym_off, sym_ent = sym_sec[4], sym_sec[9]
    out = []
    for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, pos)
        r_type = r_info & 0xffffffff
        r_sym = r_info >> 32
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, sym_off + r_sym * sym_ent)
        end = buf.index(b"\x00", str_off + st_name)
        sym_name = buf[str_off + st_name:end].decode()
        out.append({
            "r_offset": r_offset,
            "r_type": r_type,
            "r_addend": r_addend,
            "sym_name": sym_name,
            "sym_value": st_value,
            "sym_size": st_size,
            "sym_type": st_info & 0xf,
        })
    return out


def parse_dynsym_relas(buf: bytes, sections: dict):
    got_map = {}
    if ".rela.dyn" in sections:
        sec = sections[".rela.dyn"]
        for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, pos)
            if (r_info & 0xffffffff) == 8:  # R_X86_64_RELATIVE
                got_map[r_offset] = r_addend
    return got_map


def parse_symtab(buf: bytes, sections: dict, raw_secs: list):
    sec = sections[".symtab"]
    str_sec = raw_secs[sec["link"]]
    str_off = str_sec[4]
    by_name = {}
    by_va = {}
    for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, pos)
        if (st_info & 0xf) != 2 or st_size == 0:  # STT_FUNC
            continue
        end = buf.index(b"\x00", str_off + st_name)
        name = buf[str_off + st_name:end].decode()
        by_name[name] = (st_value, st_size)
        by_va.setdefault(st_value, []).append((name, st_size))
    return by_name, by_va


def build_probe(probe_dir: Path, bin_name: str, target_dir: Path, run_tests: bool):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_INCREMENTAL="0")
    common = ["--offline", "--locked", "-j", "4", "--manifest-path", str(probe_dir / "Cargo.toml")]
    subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--bin", bin_name, "--release", *common, "--",
         "-C", "link-arg=-Wl,--emit-relocs"],
        check=True, env=env,
    )
    if run_tests:
        subprocess.run(["cargo", "+1.95.0", "test", *common], check=True, env=env)
    return (target_dir / "release" / bin_name).read_bytes()


def verify_build(node_bytes: bytes, node_secs: dict, node_got: dict, fde_map: dict, target_root: Path, run_tests: bool):
    bins = {
        "probe_collect": build_probe(PACKET / "probe_collect", "agy_l1shared_collect_probe", target_root / "collect", run_tests),
        "probe_cseq": build_probe(PACKET / "probe_cseq", "agy_l1shared_cseq_probe", target_root / "cseq", run_tests),
    }
    parsed = {}
    for pname, bdata in bins.items():
        secs, raw = parse_elf(bdata)
        relas = parse_rela(bdata, secs, raw, ".rela.text")
        by_name, by_va = parse_symtab(bdata, secs, raw)
        parsed[pname] = (bdata, secs, relas, by_name, by_va)

    bodies = bytearray()
    records = []
    for spec in WINDOWS:
        start, end = spec["start"], spec["end"]
        size = end - start
        if not (fde_map.get(start) == end):
            raise AssertionError(f"0x{start:x}..0x{end:x} is not an exact #115 .eh_frame FDE (got {fde_map.get(start)})")
        target_body = read_va(node_bytes, node_secs, start, size)

        bdata, psecs, relas, by_name, by_va = parsed[spec["probe"]]
        matches = [v for k, v in by_name.items() if k == spec["caller_sym"] or f"{len(spec['caller_sym'])}{spec['caller_sym']}" in k]
        if not (len(matches) >= 1):
            raise AssertionError(f"caller {spec['caller_sym']}: {matches}")
        candidates = []
        for c_va, c_sz in matches:
            for r in relas:
                if c_va <= r["r_offset"] < c_va + c_sz and r["r_type"] == 4 and spec["callee_hint"] in r["sym_name"]:
                    p_va, p_sz = r["sym_value"], r["sym_size"]
                    if p_sz == size and (p_va, r["sym_name"]) not in candidates:
                        candidates.append((p_va, r["sym_name"]))
        if not (len(candidates) >= 1):
            raise AssertionError(f"{spec['id']}: expected >=1 size-matched callee for {spec['caller_sym']}, got {candidates}")
        p_va, p_sym = candidates[0]
        source_body = read_va(bdata, psecs, p_va, size)

        fn_relas = sorted(
            [r for r in relas if p_va <= r["r_offset"] < p_va + size],
            key=lambda r: r["r_offset"],
        )
        reloc_rows = []
        for r in fn_relas:
            off = r["r_offset"] - p_va
            if not (r["r_type"] in (2, 4, 9, 41, 42)):
                raise AssertionError(f"unexpected reloc type {r['r_type']}")
            disp = struct.unpack_from("<i", target_body, off)[0]
            target_ref = start + off + 4 + disp
            row = {
                "offset": off,
                "width": 4,
                "kind": r["r_type"],
                "addend": r["r_addend"],
                "symbol": r["sym_name"],
                "target": hex(target_ref),
            }
            if r["r_type"] in (9, 41, 42):  # GOTPCREL / GOTPCRELX / REX_GOTPCRELX
                if not (target_ref in node_got):
                    raise AssertionError(f"0x{start:x}+0x{off:x}: GOT slot 0x{target_ref:x} not in #115 .rela.dyn")
                row["got_target"] = hex(node_got[target_ref])
                if not (node_got[target_ref] in fde_map):
                    raise AssertionError(f"GOT target 0x{node_got[target_ref]:x} not a #115 FDE start")
            elif r["r_type"] == 4:  # PLT32
                if r["sym_name"] == "_Unwind_Resume":
                    if not (target_ref == 0x63f0a50):
                        raise AssertionError(f"expected _Unwind_Resume@plt 0x63f0a50, got 0x{target_ref:x}")
                else:
                    if not (target_ref in fde_map):
                        raise AssertionError(f"0x{start:x}+0x{off:x}: PLT32 target 0x{target_ref:x} not a #115 FDE start")
            reloc_rows.append(row)

        comp = compare(source_body, target_body, reloc_rows)
        if not (comp["relocation_qualified"] is True and len(comp["non_relocation_difference_offsets"]) == 0):
            raise AssertionError(f"{spec['id']}: non-relocation diffs: {comp}")

        # Negative controls (must ALL fail!)
        masked_set = {r["offset"] + k for r in reloc_rows for k in range(r["width"])}
        first_unmasked = next(i for i in range(size) if i not in masked_set)
        bad_body = bytearray(source_body)
        bad_body[first_unmasked] ^= 0x01
        if not (compare(bytes(bad_body), target_body, reloc_rows)["relocation_qualified"] is False):
            raise AssertionError("1-bit flip control failed")
        for i in range(len(reloc_rows)):
            omitted = reloc_rows[:i] + reloc_rows[i + 1:]
            if not (compare(source_body, target_body, omitted)["relocation_qualified"] is False):
                raise AssertionError(f"omitted reloc {i} control failed")
        shifted = [dict(r, offset=r["offset"] - 1) for r in reloc_rows]
        if not (compare(source_body, target_body, shifted)["relocation_qualified"] is False):
            raise AssertionError("shifted reloc control failed")
        try:
            compare(source_body[:-1], target_body, reloc_rows)
            raise AssertionError("truncated body control did not fail")
        except ValueError:
            pass

        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": spec["component"],
            "dependency": spec["dependency"],
            "start": start,
            "end": end,
            "size": size,
            "symbol": p_sym,
            "source_offset": len(bodies),
            "target_body_sha256": sha256_bytes(target_body),
            "source_body_sha256": sha256_bytes(source_body),
            "comparison": comp,
            "relocations": reloc_rows,
        }
        bodies.extend(source_body)
        records.append(rec)
    return bytes(bodies), {"target_sha256": TARGET_SHA, "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)", "records": records}


def check_offline_only():
    """Fast offline verification of committed bodies.bin & records.json against hl-node."""
    node_bytes = TARGET.read_bytes()
    if not (sha256_bytes(node_bytes) == TARGET_SHA):
        raise AssertionError()
    node_secs, _ = parse_elf(node_bytes)
    fde_map = {f["start"]: f["end"] for f in eh_frame_records(node_bytes)[1]}
    rec_doc = json.loads((PACKET / "records.json").read_text())
    bodies = (PACKET / "bodies.bin").read_bytes()
    if not (rec_doc["target_sha256"] == TARGET_SHA):
        raise AssertionError()
    for r in rec_doc["records"]:
        start, end = r["start"], r["end"]
        if not (fde_map.get(start) == end):
            raise AssertionError()
        tb = read_va(node_bytes, node_secs, start, end - start)
        sb = bodies[r["source_offset"]:r["source_offset"] + (end - start)]
        if not (sha256_bytes(tb) == r["target_body_sha256"]):
            raise AssertionError()
        if not (sha256_bytes(sb) == r["source_body_sha256"]):
            raise AssertionError()
        comp = compare(sb, tb, r["relocations"])
        if not (comp["relocation_qualified"] is True and len(comp["non_relocation_difference_offsets"]) == 0):
            raise AssertionError()
        # Negative control: flip first unmasked byte
        masked = {x["offset"] + k for x in r["relocations"] for k in range(x["width"])}
        pos = next(i for i in range(len(sb)) if i not in masked)
        mut = bytearray(sb)
        mut[pos] ^= 1
        if not (compare(bytes(mut), tb, r["relocations"])["relocation_qualified"] is False):
            raise AssertionError()
    return rec_doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild twice and write bodies.bin, records.json, and byte-windows shard")
    ap.add_argument("--self-test", action="store_true", help="Full double-rebuild + Rust unit tests + negative controls")
    ap.add_argument("--offline-only", action="store_true", help="Verify committed bodies.bin & records.json without rebuilding")
    args = ap.parse_args()

    if args.offline_only:
        doc = check_offline_only()
        print(f"OFFLINE CHECK PASS: {len(doc['records'])} windows, {sum(r['size'] for r in doc['records'])} B")
        return

    node_bytes = TARGET.read_bytes()
    if not (sha256_bytes(node_bytes) == TARGET_SHA):
        raise AssertionError("target SHA-256 mismatch")
    node_secs, _ = parse_elf(node_bytes)
    node_got = parse_dynsym_relas(node_bytes, node_secs)
    fde_map = {f["start"]: f["end"] for f in eh_frame_records(node_bytes)[1]}

    with tempfile.TemporaryDirectory(prefix="agy_l1shared_b1_") as td:
        b1, r1 = verify_build(node_bytes, node_secs, node_got, fde_map, Path(td) / "run1", run_tests=True)
        b2, r2 = verify_build(node_bytes, node_secs, node_got, fde_map, Path(td) / "run2", run_tests=False)
        if not (b1 == b2 and r1 == r2):
            raise AssertionError("non-deterministic rebuild!")

    rec_bytes = (json.dumps(r1, indent=2) + "\n").encode()
    if args.write:
        (PACKET / "bodies.bin").write_bytes(b1)
        (PACKET / "records.json").write_bytes(rec_bytes)
    else:
        if not ((PACKET / "bodies.bin").read_bytes() == b1):
            raise AssertionError("bodies.bin drift")
        if not ((PACKET / "records.json").read_bytes() == rec_bytes):
            raise AssertionError("records.json drift")

    total_b = sum(r["size"] for r in r1["records"])
    raw_eq = sum(r["comparison"]["raw_equal_bytes"] for r in r1["records"])
    total_rel = sum(len(r["relocations"]) for r in r1["records"])
    print(f"PASS: 2 deterministic builds, {len(r1['records'])} FDEs, {total_b} B total, {raw_eq}/{total_b} raw-equal, {total_rel} relocations, 0 non-relocation diffs, all unit tests & negative controls passed.")


if __name__ == "__main__":
    main()
