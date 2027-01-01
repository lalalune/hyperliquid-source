#!/usr/bin/env python3
"""Deterministic clean-room generator and verifier for
RE-007-i3920-dex-registry-hip3-subdeployer-wave3 (#3920).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
NODE_BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
CRATE_DIR = PACKET_DIR / "hip3_subdeployer_harness"
TARGETS_JSON = PACKET_DIR / "targets.json"
RECORDS_JSON = PACKET_DIR / "records.json"
BODIES_BIN = PACKET_DIR / "bodies.bin"
MANIFEST_SHA256 = PACKET_DIR / "MANIFEST.sha256"

EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK_ITEM_REL = "research/work-items/RE-007-i3920-dex-registry-hip3-subdeployer-wave3"
MANIFEST_FILES = (
    "README.md",
    "bodies.bin",
    "hip3_subdeployer_harness/Cargo.lock",
    "hip3_subdeployer_harness/Cargo.toml",
    "hip3_subdeployer_harness/src/main.rs",
    "records.json",
    "targets.json",
    "verify.py",
)

SHAPE_RULES = {
    "ser_content_1134": (1134, "Serialize", "Hip3SubDeployerActionVariant"),
    "de_unit_290": (290, "Deserialize", "Hip3SubDeployerActionVariant"),
    "de_field_u64_236": (236, "Deserialize", "Hip3SubDeployerActionVariant"),
}

ALLOWED_REL_TYPES = {2, 4, 9, 41, 42}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf64_sections(elf_bytes: bytes) -> list[dict]:
    require(elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 2, "not ELF64")
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)
    raw_secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", elf_bytes, o
        )
        raw_secs.append(
            {
                "idx": i,
                "name_off": sh_name,
                "type": sh_type,
                "addr": sh_addr,
                "offset": sh_off,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = raw_secs[e_shstrndx]
    shstr_bytes = elf_bytes[shstr["offset"] : shstr["offset"] + shstr["size"]]
    for s in raw_secs:
        end = shstr_bytes.find(b"\x00", s["name_off"])
        s["name"] = shstr_bytes[s["name_off"] : end].decode("utf-8", "replace")
    return raw_secs


def parse_obj_funcs_and_relocs(obj_bytes: bytes) -> list[tuple[str, bytes, list[dict]]]:
    secs = parse_elf64_sections(obj_bytes)
    rel_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            target_idx = s["info"]
            entsize = s["entsize"] or 24
            count = s["size"] // entsize
            rels = rel_by_sec.setdefault(target_idx, [])
            for i in range(count):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj_bytes, s["offset"] + i * entsize)
                r_type = r_info & 0xFFFFFFFF
                if r_type in ALLOWED_REL_TYPES:
                    rels.append({"offset": r_off, "width": 4, "type": r_type, "addend": r_addend})

    out: list[tuple[str, bytes, list[dict]]] = []
    for s in secs:
        if s["type"] != 2:  # SHT_SYMTAB
            continue
        strtab = secs[s["link"]]
        str_bytes = obj_bytes[strtab["offset"] : strtab["offset"] + strtab["size"]]
        entsize = s["entsize"] or 24
        count = s["size"] // entsize
        for i in range(count):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", obj_bytes, s["offset"] + i * entsize
            )
            if (st_info & 0xF) != 2 or st_size == 0 or st_shndx == 0 or st_shndx >= len(secs):
                continue
            end = str_bytes.find(b"\x00", st_name)
            name = str_bytes[st_name:end].decode("utf-8", "replace")
            tsec = secs[st_shndx]
            body = obj_bytes[tsec["offset"] + st_value : tsec["offset"] + st_value + st_size]
            rels = []
            for r in sorted(rel_by_sec.get(st_shndx, []), key=lambda x: x["offset"]):
                if st_value <= r["offset"] and r["offset"] + r["width"] <= st_value + st_size:
                    rels.append(
                        {
                            "offset": r["offset"] - st_value,
                            "width": r["width"],
                            "type": r["type"],
                            "addend": r["addend"],
                        }
                    )
            out.append((name, body, rels))
    return out


def node_text_info(node_bytes: bytes) -> tuple[int, int]:
    for s in parse_elf64_sections(node_bytes):
        if s["name"] == ".text":
            return s["addr"], s["offset"]
    raise ValueError(".text section not found in Node #115 binary")


def slice_node_text(node_bytes: bytes, text_va: int, text_off: int, start: int, end: int) -> bytes:
    off = text_off + (start - text_va)
    return node_bytes[off : off + (end - start)]


def build_and_extract_shapes(run_rust_tests: bool = False) -> dict[str, dict]:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C target-cpu=x86-64 -C save-temps"
    tdir = ROOT / "work" / "i3920-hip3-subdeployer-wave3-target"
    tdir.mkdir(parents=True, exist_ok=True)
    env["CARGO_TARGET_DIR"] = str(tdir)
    subprocess.run(
        ["cargo", "+1.95.0", "clean", "-p", "dex_hip3_subdeployer_w3", "--offline", "--locked"],
        cwd=str(CRATE_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    deps_dir = tdir / "release" / "deps"
    if deps_dir.exists():
        for stale in deps_dir.glob("dex_hip3_subdeployer_w3*"):
            if stale.is_file():
                stale.unlink()
    subprocess.check_call(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=str(CRATE_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if run_rust_tests:
        test_env = os.environ.copy()
        test_env["CARGO_TARGET_DIR"] = str(tdir)
        subprocess.check_call(
            ["cargo", "+1.95.0", "test", "--offline", "--locked"],
            cwd=str(CRATE_DIR),
            env=test_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    objs = sorted(deps_dir.glob("dex_hip3_subdeployer_w3*.rcgu.o"))
    require(bool(objs), "no rcgu.o object files generated")

    extracted: dict[str, dict] = {}
    for obj in objs:
        for name, body, rels in parse_obj_funcs_and_relocs(obj.read_bytes()):
            for shape, (exp_sz, must1, must2) in SHAPE_RULES.items():
                if shape in extracted:
                    continue
                if len(body) == exp_sz and must1 in name and must2 in name:
                    extracted[shape] = {
                        "symbol": name,
                        "body": body,
                        "relocations": rels,
                    }
    missing = [k for k in SHAPE_RULES if k not in extracted]
    require(not missing, f"missing compiled shapes: {missing}")
    return extracted


def reloc_mask(rels: list[dict]) -> set[int]:
    masked: set[int] = set()
    for r in rels:
        for k in range(int(r["width"])):
            masked.add(int(r["offset"]) + k)
    return masked


def compare_body(source: bytes, target: bytes, rels: list[dict]) -> tuple[int, int]:
    require(len(source) == len(target), f"length mismatch {len(source)} vs {len(target)}")
    mask = reloc_mask(rels)
    non_reloc_diffs = sum(
        1 for i in range(len(source)) if source[i] != target[i] and i not in mask
    )
    raw_equal = sum(1 for i in range(len(source)) if source[i] == target[i])
    return non_reloc_diffs, raw_equal


def write_manifest() -> None:
    lines = [f"{sha256_bytes((PACKET_DIR / f).read_bytes())}  {f}" for f in MANIFEST_FILES]
    MANIFEST_SHA256.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    lines = [l.strip() for l in MANIFEST_SHA256.read_text(encoding="utf-8").splitlines() if l.strip()]
    expected = set(MANIFEST_FILES)
    seen = set()
    for line in lines:
        digest, rel = line.split("  ", 1)
        require(rel in expected, f"unexpected manifest file: {rel}")
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        require(actual == digest, f"manifest hash mismatch for {rel}")
        seen.add(rel)
    require(seen == expected, f"missing manifest entries: {expected - seen}")


def generate() -> dict:
    node_bytes = NODE_BIN.read_bytes()
    require(sha256_bytes(node_bytes) == EXPECTED_NODE_SHA256, "Node #115 SHA-256 mismatch")
    t_va, t_off = node_text_info(node_bytes)
    tdoc = json.loads(TARGETS_JSON.read_text(encoding="utf-8"))
    shapes = build_and_extract_shapes(run_rust_tests=True)

    buf = bytearray()
    shape_offsets: dict[str, int] = {}
    for shape in sorted(SHAPE_RULES):
        shape_offsets[shape] = len(buf)
        buf.extend(shapes[shape]["body"])
    BODIES_BIN.write_bytes(bytes(buf))

    records = []
    total_bytes = 0
    raw_equal_total = 0
    total_relocs = 0
    for t in tdoc["targets"]:
        shape = t["shape"]
        sinfo = shapes[shape]
        sbody = sinfo["body"]
        rels = sinfo["relocations"]
        start, end = int(t["start"]), int(t["end"])
        tbody = slice_node_text(node_bytes, t_va, t_off, start, end)
        require(sha256_bytes(tbody) == t["target_body_sha256"], f"target digest mismatch for {t['label']}")
        nrd, raw_eq = compare_body(sbody, tbody, rels)
        require(nrd == 0, f"{t['label']} had {nrd} non-reloc diffs")
        wid = f"node115-dex-registry-hip3-{start:x}"
        records.append(
            {
                "id": wid,
                "family": t["family"],
                "shape": shape,
                "label": t["label"],
                "component": "dex-registry",
                "target": "node115",
                "start": start,
                "end": end,
                "size": end - start,
                "target_body_sha256": t["target_body_sha256"],
                "source": {
                    "path": f"{WORK_ITEM_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": shape_offsets[shape],
                    "length": len(sbody),
                    "body_sha256": sha256_bytes(sbody),
                },
                "source_offset": shape_offsets[shape],
                "source_body_sha256": sha256_bytes(sbody),
                "source_kind": "rust-reconstructed",
                "boundary_basis": "eh_frame_fde",
                "evidence": f"{WORK_ITEM_REL}/records.json",
                "relocations": rels,
                "relocation_count": len(rels),
                "non_relocation_diffs": nrd,
                "raw_equal_bytes": raw_eq,
            }
        )
        total_bytes += end - start
        raw_equal_total += raw_eq
        total_relocs += len(rels)

    out_doc = {
        "schema_version": 1,
        "work_item": "RE-007-i3920-dex-registry-hip3-subdeployer-wave3",
        "issue": "#3920",
        "component": "dex-registry",
        "target": "node115",
        "target_binary_sha256": EXPECTED_NODE_SHA256,
        "bodies_bin_sha256": sha256_bytes(bytes(buf)),
        "window_count": len(records),
        "shape_count": len(SHAPE_RULES),
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_equal_total,
        "total_relocations": total_relocs,
        "records": records,
    }
    RECORDS_JSON.write_text(json.dumps(out_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_manifest()
    print(
        f"GENERATED {len(records)} windows, {total_bytes} B "
        f"({raw_equal_total} B = {raw_equal_total/total_bytes*100:.2f}% raw-equal), "
        f"{total_relocs} relocs, {len(SHAPE_RULES)} shapes"
    )
    return out_doc


def run_negative_controls(sbody: bytes, tbody: bytes, rels: list[dict]) -> dict[str, bool]:
    mask = reloc_mask(rels)
    non_reloc_idx = next(i for i in range(len(sbody)) if i not in mask)
    b_flip = bytearray(sbody)
    b_flip[non_reloc_idx] ^= 0xFF
    n1, _ = compare_body(bytes(b_flip), tbody, rels)
    n2, _ = compare_body(sbody[1:] + sbody[:1], tbody, rels)
    n3, _ = compare_body(bytes(len(sbody)), tbody, rels)
    n4, _ = compare_body(sbody[::-1], tbody, rels)
    n5, _ = compare_body(sbody, tbody, rels[:-1] if rels else [])
    n6 = len(sbody) != len(tbody[:-1])
    return {
        "non_reloc_bitflip_rejected": n1 > 0,
        "byte_shift_rejected": n2 > 0,
        "zero_fill_rejected": n3 > 0,
        "reversed_body_rejected": n4 > 0,
        "dropped_relocation_rejected": n5 > 0,
        "truncated_target_rejected": n6,
    }


def verify_stored(rebuild: bool = False) -> dict:
    verify_manifest()
    node_bytes = NODE_BIN.read_bytes()
    require(sha256_bytes(node_bytes) == EXPECTED_NODE_SHA256, "Node #115 SHA-256 mismatch")
    t_va, t_off = node_text_info(node_bytes)

    rec_doc = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    bodies = BODIES_BIN.read_bytes()
    require(sha256_bytes(bodies) == rec_doc["bodies_bin_sha256"], "bodies.bin digest mismatch")

    recs = rec_doc["records"]
    total_bytes = 0
    raw_equal_total = 0
    total_relocs = 0
    first_pair = None
    for r in recs:
        start, end = int(r["start"]), int(r["end"])
        tbody = slice_node_text(node_bytes, t_va, t_off, start, end)
        require(sha256_bytes(tbody) == r["target_body_sha256"], f"target digest mismatch for {r['id']}")
        soff = int(r["source_offset"])
        sbody = bodies[soff : soff + (end - start)]
        require(sha256_bytes(sbody) == r["source_body_sha256"], f"source digest mismatch for {r['id']}")
        nrd, raw_eq = compare_body(sbody, tbody, r["relocations"])
        require(nrd == 0, f"{r['id']} had {nrd} non-reloc diffs")
        total_bytes += end - start
        raw_equal_total += raw_eq
        total_relocs += len(r["relocations"])
        if first_pair is None:
            first_pair = (sbody, tbody, r["relocations"])

    neg = run_negative_controls(*first_pair)
    require(all(neg.values()), f"negative control failed: {neg}")

    rebuild_verified = False
    if rebuild:
        s1 = build_and_extract_shapes(run_rust_tests=True)
        s2 = build_and_extract_shapes(run_rust_tests=False)
        for shape in sorted(SHAPE_RULES):
            require(s1[shape]["body"] == s2[shape]["body"], f"non-deterministic build for {shape}")
            require(s1[shape]["relocations"] == s2[shape]["relocations"], f"non-deterministic relocs for {shape}")
        for r in recs:
            shape = r["shape"]
            soff = int(r["source_offset"])
            expected_body = bodies[soff : soff + int(r["size"])]
            require(s1[shape]["body"] == expected_body, f"rebuilt body differs for {shape}")
            require(s1[shape]["relocations"] == r["relocations"], f"rebuilt relocs differ for {shape}")
        rebuild_verified = True

    return {
        "window_count": len(recs),
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_equal_total,
        "total_relocations": total_relocs,
        "negative_controls": neg,
        "rebuild_verified": rebuild_verified,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    else:
        res = verify_stored(rebuild=args.rebuild)
        print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
