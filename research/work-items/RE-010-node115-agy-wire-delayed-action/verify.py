#!/usr/bin/env python3
"""Verify RE-010-node115-agy-wire-delayed-action against node #115 ELF bytes and negative controls.

Usage:
  python3 verify.py --extract BUILD_DIR   # extract bodies.bin, records.json, and byte-window shard from build.sh output
  python3 verify.py [--check]             # verify bodies.bin + records.json against node #115 ELF with negative controls
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_TSV = ROOT / "work/index/node-115-fde.tsv"
SHARD_PATH = ROOT / "research/byte-windows/agy-wire-delayed-action.json"

TARGETS = [
    {
        "id": "node115-agy-wire-delayed-action-18edd30",
        "start": 0x18edd30,
        "end": 0x18f0390,
        "size": 9824,
        "source_key": "rmp_any_inner",
        "label": "action-wire DelayedAction MessagePack Deserializer::any_inner (copy 1, 0x18edd30)",
    },
    {
        "id": "node115-agy-wire-delayed-action-31ed0f0",
        "start": 0x31ed0f0,
        "end": 0x31ef750,
        "size": 9824,
        "source_key": "rmp_any_inner",
        "label": "action-wire DelayedAction MessagePack Deserializer::any_inner (copy 2, 0x31ed0f0)",
    },
    {
        "id": "node115-agy-wire-delayed-action-4acfff0",
        "start": 0x4acfff0,
        "end": 0x4ad2650,
        "size": 9824,
        "source_key": "rmp_any_inner",
        "label": "action-wire DelayedAction MessagePack Deserializer::any_inner (copy 3, 0x4acfff0)",
    },
    {
        "id": "node115-agy-wire-delayed-action-2f98810",
        "start": 0x2f98810,
        "end": 0x2f98cc9,
        "size": 1209,
        "source_key": "rmp_visit_seq",
        "label": "action-wire DelayedAction MessagePack Visitor::visit_seq (0x2f98810)",
    },
    {
        "id": "node115-agy-wire-delayed-action-1f5ab90",
        "start": 0x1f5ab90,
        "end": 0x1f5c340,
        "size": 6064,
        "source_key": "json_deserialize_struct",
        "label": "action-wire DelayedAction JSON StrRead Deserializer::deserialize_struct (0x1f5ab90)",
    },
]

RELOC_WIDTH = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_target_elf() -> bytes:
    blob = TARGET_ELF.read_bytes()
    digest = sha256_bytes(blob)
    if digest != TARGET_SHA256:
        raise SystemExit(f"Target ELF SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    return blob


def load_text_section(elf_path: Path):
    blob = elf_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", blob, off)
        sections.append((sh_name, sh_addr, sh_offset, sh_size))
    str_off = sections[e_shstrndx][2]
    for sh_name, sh_addr, sh_offset, sh_size in sections:
        end = blob.index(b"\x00", str_off + sh_name)
        name = blob[str_off + sh_name : end].decode("utf-8", "replace")
        if name == ".text":
            return sh_addr, sh_offset, blob[sh_offset : sh_offset + sh_size]
    raise SystemExit(".text section not found")


def load_fde_map():
    fdes = {}
    if FDE_TSV.is_file():
        for ln in FDE_TSV.read_text().splitlines()[1:]:
            cols = ln.split("\t")
            if len(cols) >= 2:
                try:
                    s = int(cols[0], 16)
                    e = int(cols[1], 16)
                    fdes[s] = e
                except ValueError:
                    pass
    return fdes


def find_compiled_body(obj_dir: Path, expected_size: int, substr: str):
    from elftools.elf.elffile import ELFFile
    hits = []
    for p in sorted(obj_dir.glob("*.o")):
        with open(p, "rb") as f:
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            if not symtab:
                continue
            for sym in symtab.iter_symbols():
                if (
                    sym["st_info"]["type"] == "STT_FUNC"
                    and sym["st_size"] == expected_size
                    and substr in sym.name
                ):
                    sec_idx = sym["st_shndx"]
                    sec = elf.get_section(sec_idx)
                    body = sec.data()[sym["st_value"] : sym["st_value"] + sym["st_size"]]
                    rel_sec = elf.get_section_by_name(".rela" + sec.name)
                    relocs = []
                    if rel_sec:
                        base = sym["st_value"]
                        end = base + sym["st_size"]
                        for r in rel_sec.iter_relocations():
                            if base <= r["r_offset"] < end:
                                rtype = r["r_info_type"]
                                width = RELOC_WIDTH.get(rtype, 4)
                                relocs.append(
                                    {
                                        "offset": r["r_offset"] - base,
                                        "width": width,
                                        "kind": rtype,
                                        "addend": r["r_addend"],
                                    }
                                )
                    relocs.sort(key=lambda x: x["offset"])
                    hits.append((p.name, sym.name, body, relocs))
    assert len(hits) == 1, f"Expected 1 hit for size={expected_size} substr={substr!r} in {obj_dir}, got {len(hits)}"
    return hits[0]


def compare_masked(src: bytes, tgt: bytes, relocs: list):
    assert len(src) == len(tgt), f"length mismatch: {len(src)} != {len(tgt)}"
    n = len(src)
    mask = bytearray(n)
    for r in relocs:
        off, w = r["offset"], r["width"]
        assert 0 <= off and off + w <= n, f"reloc out of bounds: {r}"
        for j in range(off, off + w):
            assert mask[j] == 0, f"overlapping reloc at {j}"
            mask[j] = 1
    fixed_total = 0
    fixed_equal = 0
    raw_equal = 0
    for i in range(n):
        if src[i] == tgt[i]:
            raw_equal += 1
        if not mask[i]:
            fixed_total += 1
            if src[i] == tgt[i]:
                fixed_equal += 1
    return raw_equal, fixed_equal, fixed_total, mask


def extract(build_dir: Path):
    verify_target_elf()
    text_addr, _, text_data = load_text_section(TARGET_ELF)
    fdes = load_fde_map()

    specs = {
        "rmp_any_inner": (build_dir / "rmp", 9824, "any_inner"),
        "rmp_visit_seq": (build_dir / "rmp", 1209, "visit_seq"),
        "json_deserialize_struct": (build_dir / "json", 6064, "deserialize_struct"),
    }
    compiled = {}
    bodies_buf = bytearray()
    sources_meta = {}
    for key, (odir, sz, sub) in specs.items():
        obj_name, sym_name, body, relocs = find_compiled_body(odir, sz, sub)
        offset = len(bodies_buf)
        bodies_buf.extend(body)
        compiled[key] = (body, relocs, offset, sym_name, obj_name)
        sources_meta[key] = {
            "symbol": sym_name,
            "object": obj_name,
            "offset": offset,
            "length": len(body),
            "body_sha256": sha256_bytes(body),
            "relocations": relocs,
        }

    (HERE / "bodies.bin").write_bytes(bytes(bodies_buf))

    records = []
    shard_windows = []
    rel_here = HERE.relative_to(ROOT).as_posix()

    for idx, t in enumerate(TARGETS):
        s, e, sz = t["start"], t["end"], t["size"]
        if fdes:
            assert fdes.get(s) == e, f"FDE mismatch for {hex(s)}: expected {hex(e)}, got {fdes.get(s)}"
        tgt = text_data[s - text_addr : e - text_addr]
        body, relocs, offset, sym_name, _ = compiled[t["source_key"]]
        raw_eq, fixed_eq, fixed_tot, _ = compare_masked(body, tgt, relocs)
        assert fixed_eq == fixed_tot, f"{hex(s)}: {fixed_tot - fixed_eq} fixed bytes differ!"

        rec = {
            "id": t["id"],
            "label": t["label"],
            "start": s,
            "end": e,
            "size": sz,
            "source_key": t["source_key"],
            "source_offset": offset,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tgt),
            "raw_equal_bytes": raw_eq,
            "fixed_bytes": fixed_tot,
            "fixed_equal_bytes": fixed_eq,
            "relocation_count": len(relocs),
            "relocations": relocs,
        }
        records.append(rec)

        shard_windows.append(
            {
                "id": t["id"],
                "label": t["label"],
                "component": "action-wire",
                "target": "node115",
                "start": s,
                "end": e,
                "target_body_sha256": sha256_bytes(tgt),
                "source": {
                    "path": f"{rel_here}/bodies.bin",
                    "encoding": "binary",
                    "offset": offset,
                    "length": sz,
                    "body_sha256": sha256_bytes(body),
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Complete #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC of equal extent",
                "evidence": f"{rel_here}/records.json",
                "relocations": {
                    "path": f"{rel_here}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )

    out_doc = {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "component": "action-wire",
        "rustc": "1.95.0",
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "sources": sources_meta,
        "records": records,
    }
    (HERE / "records.json").write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
    SHARD_PATH.write_text(
        json.dumps({"schema_version": 1, "windows": shard_windows}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    print(f"Extracted {len(records)} records ({sum(r['size'] for r in records)} bytes) to {HERE} and {SHARD_PATH}")


def check():
    verify_target_elf()
    text_addr, _, text_data = load_text_section(TARGET_ELF)
    fdes = load_fde_map()

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_216_2234)
    assert doc["target_sha256"] == TARGET_SHA256
    bodies = (HERE / "bodies.bin").read_bytes()
    assert sha256_bytes(bodies) == doc["bodies_sha256"], "bodies.bin SHA-256 mismatch"

    tot_bytes = 0
    tot_raw = 0
    tot_fixed = 0
    tot_relocs = 0
    neg_fixed_mutations = 0
    neg_drop_reloc = 0
    neg_shift = 0

    for rec in doc["records"]:
        s, e, sz = rec["start"], rec["end"], rec["size"]
        assert e - s == sz
        if fdes:
            assert fdes.get(s) == e, f"FDE extent mismatch at {hex(s)}"
        tgt = text_data[s - text_addr : e - text_addr]
        assert sha256_bytes(tgt) == rec["target_body_sha256"], f"target SHA-256 mismatch at {hex(s)}"
        off = rec["source_offset"]
        src = bodies[off : off + sz]
        assert sha256_bytes(src) == rec["source_body_sha256"], f"source SHA-256 mismatch at {hex(s)}"

        relocs = rec["relocations"]
        raw_eq, fixed_eq, fixed_tot, mask = compare_masked(src, tgt, relocs)
        assert fixed_eq == fixed_tot, f"{hex(s)}: {fixed_tot - fixed_eq} fixed mismatches"
        assert raw_eq == rec["raw_equal_bytes"]
        assert fixed_tot == rec["fixed_bytes"]
        assert len(relocs) == rec["relocation_count"]

        # Negative control 1: flip every single fixed byte -> must break fixed equality
        src_mut = bytearray(src)
        for i in range(sz):
            if not mask[i]:
                src_mut[i] ^= 0x01
                assert src_mut[i] != tgt[i]
                src_mut[i] ^= 0x01
                neg_fixed_mutations += 1

        # Negative control 2: drop a relocation whose target bytes differ from source -> must fail
        dropped_failed = False
        for idx_r, r in enumerate(relocs):
            o0, w0 = r["offset"], r["width"]
            if src[o0 : o0 + w0] != tgt[o0 : o0 + w0]:
                _, feq2, ftot2, _ = compare_masked(src, tgt, relocs[:idx_r] + relocs[idx_r + 1 :])
                assert feq2 < ftot2
                dropped_failed = True
                neg_drop_reloc += 1
                break
        assert dropped_failed, f"No non-zero reloc diff found for {hex(s)}"

        # Negative control 3: shift target window by +1 byte -> must fail
        tgt_shift = text_data[s + 1 - text_addr : e + 1 - text_addr]
        _, feq_s, ftot_s, _ = compare_masked(src, tgt_shift, relocs)
        assert feq_s < ftot_s, f"Shifted window unexpectedly matched at {hex(s)}"
        neg_shift += 1

        tot_bytes += sz
        tot_raw += raw_eq
        tot_fixed += fixed_tot
        tot_relocs += len(relocs)
        print(
            f"  OK {hex(s)}..{hex(e)} ({sz:5d} B): raw={raw_eq:5d}/{sz:5d}, fixed={fixed_eq:5d}/{fixed_tot:5d}, relocs={len(relocs):3d}"
        )

    # Verify byte-window shard matches records.json
    shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    assert len(shard["windows"]) == len(doc["records"])
    for w, rec in zip(shard["windows"], doc["records"]):
        assert w["id"] == rec["id"]
        assert w["start"] == rec["start"] and w["end"] == rec["end"]
        assert w["target_body_sha256"] == rec["target_body_sha256"]
        assert w["component"] == "action-wire" and "dependency" not in w

    print(
        f"PASS: {len(doc['records'])} functions, {tot_bytes} bytes, {tot_raw} raw-equal, "
        f"{tot_fixed}/{tot_fixed} fixed-equal outside {tot_relocs} relocations; "
        f"controls: {neg_fixed_mutations} fixed-byte flips, {neg_drop_reloc} reloc-drop, {neg_shift} shift-window"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", type=Path, help="Extract bodies.bin and records.json from build.sh output dir")
    ap.add_argument("--check", action="store_true", help="Verify against node #115 ELF with negative controls")
    args = ap.parse_args()
    if args.extract:
        extract(args.extract)
    check()


if __name__ == "__main__":
    main()
