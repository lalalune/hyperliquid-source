#!/usr/bin/env python3
"""Verify RE-010-node115-agy-wire-signable-and-votes against node #115 ELF with negative controls.

Pure stdlib Python for --check (no pyelftools/capstone required).
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_TSV = ROOT / "work/index/node-115-fde.tsv"
SHARD_PATH = ROOT / "research/byte-windows/agy-wire-signable-and-votes.json"

TARGETS = [
    {
        "id": "node115-agy-wire-rmp-signable-agent-36aa9a0",
        "start": 0x36aa9a0,
        "end": 0x36aade6,
        "size": 1094,
        "subdir": "rmp_sig",
        "substr": "make_agent",
        "label": "action-wire rmp_signable.rs Agent preimage/keccak constructor (0x36aa9a0)",
    },
    {
        "id": "node115-agy-wire-rmp-signable-multi-3c267e0",
        "start": 0x3c267e0,
        "end": 0x3c26bec,
        "size": 1036,
        "subdir": "rmp_sig",
        "substr": "make_multi",
        "label": "action-wire rmp_signable.rs SendMultiSig preimage/keccak constructor (0x3c267e0)",
    },
    {
        "id": "node115-agy-wire-abci-order-extend-3d98140",
        "start": 0x3d98140,
        "end": 0x3d984c5,
        "size": 901,
        "subdir": "abci_ord",
        "substr": "extend_desugared",
        "label": "action-wire ABCI order encoding Vec::extend_desugared (0x3d98140)",
    },
]

RELOC_WIDTH = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}


def _strict_object_pairs_222_0134(pairs):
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
                    fdes[int(cols[0], 16)] = int(cols[1], 16)
                except ValueError:
                    pass
    return fdes


def find_compiled_body(obj_dir: Path, expected_size: int, substr: str):
    from elftools.elf.elffile import ELFFile
    hits = []
    for p in sorted(obj_dir.glob("*.o")):
        raw = p.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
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
                    sec = elf.get_section(sym["st_shndx"])
                    body = sec.data()[sym["st_value"] : sym["st_value"] + sym["st_size"]]
                    rel_sec = elf.get_section_by_name(".rela" + sec.name)
                    relocs = []
                    if rel_sec:
                        base = sym["st_value"]
                        end = base + sym["st_size"]
                        for r in rel_sec.iter_relocations():
                            if base <= r["r_offset"] < end:
                                rtype = r["r_info_type"]
                                relocs.append(
                                    {
                                        "offset": r["r_offset"] - base,
                                        "width": RELOC_WIDTH.get(rtype, 4),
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
    fixed_total = fixed_equal = raw_equal = 0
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
    bodies_buf = bytearray()
    records = []
    shard_windows = []
    rel_here = HERE.relative_to(ROOT).as_posix()

    for idx, t in enumerate(TARGETS):
        s, e, sz = t["start"], t["end"], t["size"]
        if fdes:
            assert fdes.get(s) == e, f"FDE mismatch for {hex(s)}"
        tgt = text_data[s - text_addr : e - text_addr]
        obj_name, sym_name, body, relocs = find_compiled_body(build_dir / t["subdir"], sz, t["substr"])
        raw_eq, fixed_eq, fixed_tot, _ = compare_masked(body, tgt, relocs)
        assert fixed_eq == fixed_tot, f"{hex(s)}: {fixed_tot - fixed_eq} fixed bytes differ!"

        offset = len(bodies_buf)
        bodies_buf.extend(body)
        records.append(
            {
                "id": t["id"],
                "label": t["label"],
                "start": s,
                "end": e,
                "size": sz,
                "symbol": sym_name,
                "object": obj_name,
                "source_offset": offset,
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tgt),
                "raw_equal_bytes": raw_eq,
                "fixed_bytes": fixed_tot,
                "fixed_equal_bytes": fixed_eq,
                "relocation_count": len(relocs),
                "relocations": relocs,
            }
        )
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

    (HERE / "bodies.bin").write_bytes(bytes(bodies_buf))
    doc = {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "component": "action-wire",
        "rustc": "1.95.0",
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": records,
    }
    (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    SHARD_PATH.write_text(
        json.dumps({"schema_version": 1, "windows": shard_windows}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    tot_sz = sum(r["size"] for r in records)
    print(f"Extracted {len(records)} records ({tot_sz} bytes) to {HERE} and {SHARD_PATH}")


def check():
    verify_target_elf()
    text_addr, _, text_data = load_text_section(TARGET_ELF)
    fdes = load_fde_map()
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_222_0134)
    assert doc["target_sha256"] == TARGET_SHA256
    bodies = (HERE / "bodies.bin").read_bytes()
    assert sha256_bytes(bodies) == doc["bodies_sha256"]

    tot_bytes = tot_raw = tot_fixed = tot_relocs = 0
    neg_fixed = neg_drop = neg_shift = 0
    for rec in doc["records"]:
        s, e, sz = rec["start"], rec["end"], rec["size"]
        assert e - s == sz
        if fdes:
            assert fdes.get(s) == e, f"FDE extent mismatch at {hex(s)}"
        tgt = text_data[s - text_addr : e - text_addr]
        assert sha256_bytes(tgt) == rec["target_body_sha256"]
        src = bodies[rec["source_offset"] : rec["source_offset"] + sz]
        assert sha256_bytes(src) == rec["source_body_sha256"]
        relocs = rec["relocations"]
        raw_eq, fixed_eq, fixed_tot, mask = compare_masked(src, tgt, relocs)
        assert fixed_eq == fixed_tot
        assert raw_eq == rec["raw_equal_bytes"] and fixed_tot == rec["fixed_bytes"]

        src_mut = bytearray(src)
        for i in range(sz):
            if not mask[i]:
                src_mut[i] ^= 0x01
                assert src_mut[i] != tgt[i]
                src_mut[i] ^= 0x01
                neg_fixed += 1
        dropped = False
        for idx_r, r in enumerate(relocs):
            o0, w0 = r["offset"], r["width"]
            if src[o0 : o0 + w0] != tgt[o0 : o0 + w0]:
                _, feq2, ftot2, _ = compare_masked(src, tgt, relocs[:idx_r] + relocs[idx_r + 1 :])
                assert feq2 < ftot2
                dropped = True
                neg_drop += 1
                break
        assert dropped
        tgt_shift = text_data[s + 1 - text_addr : e + 1 - text_addr]
        _, feq_s, ftot_s, _ = compare_masked(src, tgt_shift, relocs)
        assert feq_s < ftot_s
        neg_shift += 1

        tot_bytes += sz; tot_raw += raw_eq; tot_fixed += fixed_tot; tot_relocs += len(relocs)
        print(f"  OK {hex(s)}..{hex(e)} ({sz:5d} B): raw={raw_eq:5d}/{sz:5d}, fixed={fixed_eq:5d}/{fixed_tot:5d}, relocs={len(relocs):3d}")

    shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
    assert len(shard["windows"]) == len(doc["records"])
    for w, rec in zip(shard["windows"], doc["records"]):
        assert w["id"] == rec["id"] and w["start"] == rec["start"] and w["end"] == rec["end"]
        assert w["target_body_sha256"] == rec["target_body_sha256"]
        assert w["component"] == "action-wire" and "dependency" not in w

    n_rec = len(doc["records"])
    print(
        f"PASS: {n_rec} functions, {tot_bytes} bytes, {tot_raw} raw-equal, "
        f"{tot_fixed}/{tot_fixed} fixed-equal outside {tot_relocs} relocations; "
        f"controls: {neg_fixed} fixed-byte flips, {neg_drop} reloc-drop, {neg_shift} shift-window"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.extract:
        extract(args.extract)
    check()


if __name__ == "__main__":
    main()
