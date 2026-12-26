#!/usr/bin/env python3
"""Offline verifier and rebuilder for RE-001-i3928-core-logic-wave2 (Node #115 staking Wave 2).

Reconstructs 4 previously uncompared first-party Linux x86-64 node #115 `staking` FDEs
under `rustc +1.95.0` ThinLTO + `tikv-jemallocator = "=0.6.0"` (`#![forbid(unsafe_code)]`,
zero byte transplantation) and verifies 0 non-relocation byte diffs + 6 negative controls.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TARGETS = [
    {
        "name": "btree_unit_jailing_search_tree",
        "id": "node115-staking-i3928-w2-btree-unit-jailing-search-tree",
        "label": "staking/c_staking/jailing.rs BTreeMap<(), JailingInfo> search_tree (0x35bd510)",
        "start": 0x35BD510,
        "end": 0x35BD563,
        "symbol_sub": "btree6search",
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched 100.00% raw-equal (0 relocations) "
            "by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=yes)"
        ),
        "caller_context": "Called exclusively by 0x3d6e9d0 (c_staking/jailing.rs).",
    },
    {
        "name": "drop_l1map_into_iter_time",
        "id": "node115-staking-i3928-w2-drop-l1map-into-iter-time",
        "label": "staking/c_staking/jailing.rs drop_in_place<L1MapIntoIter<[u8; 20], Time>> (0x3d8ce70)",
        "start": 0x3D8CE70,
        "end": 0x3D8CECA,
        "symbol_sub": "drop_in_place$LT$base_stub..L1MapIntoIter",
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc "
            "clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)"
        ),
        "caller_context": "Called exclusively by 0x3d6f520 (c_staking/jailing.rs).",
    },
    {
        "name": "drop_l1map_unit_jailing",
        "id": "node115-staking-i3928-w2-drop-l1map-unit-jailing",
        "label": "staking/c_staking/jailing.rs drop_in_place<L1Map<(), JailingInfo>> (0x36d5620)",
        "start": 0x36D5620,
        "end": 0x36D568C,
        "symbol_sub": "drop_in_place$LT$base_stub..L1Map$LT$$LP$$RP$$C$base_stub..JailingInfo",
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc "
            "clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)"
        ),
        "caller_context": "Called exclusively by 0x3676a30 (c_staking/jailing.rs).",
    },
    {
        "name": "vd_bsearch_32_u64",
        "id": "node115-staking-i3928-w2-vd-bsearch-32-u64",
        "label": "staking.rs VecDeque<([u8; 32], u64)>::binary_search_by (0x455abb0)",
        "start": 0x455ABB0,
        "end": 0x455AD9C,
        "symbol_sub": "vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by",
        "boundary_basis": (
            "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc "
            "clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)"
        ),
        "caller_context": "Called exclusively by 0x4351520 (l1/src/staking.rs).",
    },
]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf64(path: Path):
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"Unsupported ELF64 little-endian input: {path}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]

    def get_str(tbl_off: int, idx: int) -> str:
        end = data.index(b"\x00", tbl_off + idx)
        return data[tbl_off + idx : end].decode("utf-8", "replace")

    named = {get_str(shstr_off, sh[0]): (i, sh) for i, sh in enumerate(secs)}
    return data, secs, named, get_str


def load_target_text() -> tuple[bytes, int, int, str]:
    bin_path = ROOT / TARGET_REL
    if not bin_path.is_file():
        raise FileNotFoundError(f"Missing target binary: {bin_path}")
    data, _secs, named, _gs = parse_elf64(bin_path)
    digest = _sha256(data)
    if digest != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: got {digest}, expected {TARGET_SHA256}")
    _, text_sh = named[".text"]
    return data, text_sh[3], text_sh[4], digest


def extract_target_window(tdata: bytes, text_va: int, text_off: int, start: int, end: int) -> bytes:
    if end <= start:
        raise ValueError(f"Invalid range {start:#x}..{end:#x}")
    lo = text_off + (start - text_va)
    hi = text_off + (end - text_va)
    return tdata[lo:hi]


def parse_obj_funcs(obj_path: Path) -> list[dict]:
    odata, osecs, onamed, get_str = parse_elf64(obj_path)
    if ".symtab" not in onamed:
        return []
    _, sym_sh = onamed[".symtab"]
    str_sh = osecs[sym_sh[6]]

    syms: list[tuple[str, int, int, int]] = []
    for pos in range(sym_sh[4], sym_sh[4] + sym_sh[5], sym_sh[9]):
        st_name, st_info, _st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", odata, pos)
        syms.append((get_str(str_sh[4], st_name), st_info, st_shndx, st_val))

    rel_by_sec: dict[int, list[dict]] = {}
    for _i, sh in enumerate(osecs):
        if sh[1] == 4:  # SHT_RELA
            target_sec = sh[7]
            rels = []
            for pos in range(sh[4], sh[4] + sh[5], sh[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", odata, pos)
                sym_idx = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[sym_idx][0] if sym_idx < len(syms) else ""
                rels.append({
                    "r_offset": r_off,
                    "kind": r_type,
                    "addend": r_add,
                    "width": 4,
                    "symbol": sym_name,
                })
            rel_by_sec[target_sec] = rels

    funcs = []
    for pos in range(sym_sh[4], sym_sh[4] + sym_sh[5], sym_sh[9]):
        st_name, st_info, _st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", odata, pos)
        if (st_info & 0xF) == 2 and st_sz > 0 and st_shndx < len(osecs):
            sh = osecs[st_shndx]
            body = odata[sh[4] + st_val : sh[4] + st_val + st_sz]
            rels = []
            for r in rel_by_sec.get(st_shndx, []):
                if st_val <= r["r_offset"] < st_val + st_sz:
                    rels.append({
                        "offset": r["r_offset"] - st_val,
                        "width": r["width"],
                        "kind": r["kind"],
                        "addend": r["addend"],
                        "symbol": r["symbol"],
                    })
            rels.sort(key=lambda x: x["offset"])
            funcs.append({
                "symbol": get_str(str_sh[4], st_name),
                "size": st_sz,
                "body": body,
                "relocations": rels,
            })
    return funcs


def compare_window(source: bytes, target: bytes, relocations: list[dict]) -> dict:
    if len(source) != len(target):
        raise ValueError(f"Length mismatch: source={len(source)} target={len(target)}")
    length = len(source)
    masked: set[int] = set()
    for r in relocations:
        off = r["offset"]
        width = r.get("width", 4)
        if off < 0 or width <= 0 or off + width > length:
            raise ValueError(f"Out-of-bounds relocation offset={off} width={width} len={length}")
        for k in range(off, off + width):
            masked.add(k)
        # Handle x86-64 GOTPCRELX relaxations if present
        kind = r.get("kind")
        if kind in (41, 42) and off >= 2:
            if source[off - 2 : off - 1] == b"\x8b" and target[off - 2 : off - 1] == b"\x8d":
                masked.add(off - 2)
            elif kind == 41 and source[off - 2 : off] == b"\xff\x15" and target[off - 2 : off] == b"\x67\xe8":
                masked.add(off - 2)
                masked.add(off - 1)
    raw_diffs = [i for i in range(length) if source[i] != target[i]]
    non_reloc_diffs = [i for i in raw_diffs if i not in masked]
    return {
        "bytes": length,
        "raw_equal_bytes": length - len(raw_diffs),
        "raw_equal": len(raw_diffs) == 0,
        "relocation_count": len(relocations),
        "relocation_bytes": len(masked),
        "non_relocation_diffs": len(non_reloc_diffs),
        "non_relocation_diff_offsets": non_reloc_diffs,
        "relocation_qualified": len(non_reloc_diffs) == 0,
    }


def build_all(cargo_target_dir: Path, tdata: bytes, text_va: int, text_off: int) -> dict[str, dict]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    env.setdefault("CARGO_BUILD_JOBS", "4")

    deps_dir = cargo_target_dir / "release" / "deps"
    (cargo_target_dir / "release" / "main_stub").unlink(missing_ok=True)
    if deps_dir.is_dir():
        for stale in deps_dir.glob("main_stub*"):
            if stale.is_file():
                stale.unlink(missing_ok=True)

    manifest = PACKET_DIR / "jailing_harness" / "Cargo.toml"
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--offline",
            "--locked",
            "--release",
            "--manifest-path",
            str(manifest),
            "-p",
            "main_stub",
            "--bin",
            "main_stub",
            "--",
            "-C",
            "save-temps",
        ],
        check=True,
        env=env,
        cwd=str(ROOT),
    )

    all_funcs: list[dict] = []
    for obj in sorted(glob.glob(str(deps_dir / "main_stub*.rcgu.o"))):
        all_funcs.extend(parse_obj_funcs(Path(obj)))

    built: dict[str, dict] = {}
    for spec in TARGETS:
        tbody = extract_target_window(tdata, text_va, text_off, spec["start"], spec["end"])
        want_sz = len(tbody)
        cands = [
            f
            for f in all_funcs
            if f["size"] == want_sz and spec["symbol_sub"] in f["symbol"]
        ]
        matched = None
        for f in cands:
            cmp_res = compare_window(f["body"], tbody, f["relocations"])
            if cmp_res["relocation_qualified"]:
                matched = f
                break
        if matched is None:
            raise RuntimeError(
                "Failed to match %s (%d B, sub=%s) among %d candidates" % (spec["name"], want_sz, spec["symbol_sub"], len(cands))
            )
        built[spec["name"]] = matched
    return built


def run_negative_controls(records: list[dict], bodies: bytes, tdata: bytes, text_va: int, text_off: int) -> int:
    passed = 0
    r0 = records[0]  # btree_unit_jailing_search_tree (0 relocs)
    src0 = bodies[r0["source_offset"] : r0["source_offset"] + r0["bytes"]]
    tgt0 = extract_target_window(tdata, text_va, text_off, r0["start"], r0["end"])

    # 1. non_reloc_1byte_flip on 0-reloc window
    flipped = bytearray(src0)
    flipped[0] ^= 0x01
    if compare_window(bytes(flipped), tgt0, r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 1 (non_reloc_1byte_flip) failed to reject")
    passed += 1

    # 2. target_va_shift_plus1
    tgt_p1 = extract_target_window(tdata, text_va, text_off, r0["start"] + 1, r0["end"] + 1)
    if compare_window(src0, tgt_p1, r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 2 (target_va_shift_plus1) failed to reject")
    passed += 1

    # 3. target_va_shift_minus1
    tgt_m1 = extract_target_window(tdata, text_va, text_off, r0["start"] - 1, r0["end"] - 1)
    if compare_window(src0, tgt_m1, r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 3 (target_va_shift_minus1) failed to reject")
    passed += 1

    # 4. dropped_relocation_entry on vd_bsearch_32_u64 (5 relocs)
    r3 = records[3]
    src3 = bodies[r3["source_offset"] : r3["source_offset"] + r3["bytes"]]
    tgt3 = extract_target_window(tdata, text_va, text_off, r3["start"], r3["end"])
    if compare_window(src3, tgt3, r3["relocations"][1:])["relocation_qualified"]:
        raise RuntimeError("Negative control 4 (dropped_relocation_entry) failed to reject")
    passed += 1

    # 5. out_of_bounds_relocation must raise ValueError
    bad_rel = list(r3["relocations"]) + [{"offset": r3["bytes"] - 2, "width": 4, "kind": 2, "addend": -4}]
    raised = False
    try:
        compare_window(src3, tgt3, bad_rel)
    except ValueError:
        raised = True
    if not raised:
        raise RuntimeError("Negative control 5 (out_of_bounds_relocation) failed to raise ValueError")
    passed += 1

    # 6. dropped_relocation_entry on drop_l1map_unit_jailing (5 relocs)
    r2 = records[2]
    src2 = bodies[r2["source_offset"] : r2["source_offset"] + r2["bytes"]]
    tgt2 = extract_target_window(tdata, text_va, text_off, r2["start"], r2["end"])
    if compare_window(src2, tgt2, r2["relocations"][:-1])["relocation_qualified"]:
        raise RuntimeError("Negative control 6 (drop_l1map_dropped_reloc) failed to reject")
    passed += 1

    return passed


def write_packet(cargo_target_dir: Path) -> None:
    tdata, text_va, text_off, digest = load_target_text()
    built = build_all(cargo_target_dir, tdata, text_va, text_off)

    bodies_buf = bytearray()
    records = []
    for spec in TARGETS:
        b = built[spec["name"]]
        src_body: bytes = b["body"]
        tgt_body = extract_target_window(tdata, text_va, text_off, spec["start"], spec["end"])
        cmp_res = compare_window(src_body, tgt_body, b["relocations"])
        if not cmp_res["relocation_qualified"]:
            raise RuntimeError("Unqualified match for %s: %s" % (spec["name"], cmp_res))
        src_off = len(bodies_buf)
        bodies_buf.extend(src_body)
        rel_rows = [
            {
                "offset": r["offset"],
                "width": r["width"],
                "kind": r["kind"],
                "addend": r["addend"],
                "symbol": r["symbol"],
            }
            for r in b["relocations"]
        ]
        records.append({
            "name": spec["name"],
            "id": spec["id"],
            "label": spec["label"],
            "component": "staking",
            "target": "node115",
            "start": spec["start"],
            "end": spec["end"],
            "start_hex": hex(spec["start"]),
            "end_hex": hex(spec["end"]),
            "bytes": cmp_res["bytes"],
            "source_offset": src_off,
            "source_body_sha256": _sha256(src_body),
            "target_body_sha256": _sha256(tgt_body),
            "symbol": b["symbol"],
            "boundary_basis": spec["boundary_basis"],
            "caller_context": spec["caller_context"],
            "raw_equal": cmp_res["raw_equal"],
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_count": cmp_res["relocation_count"],
            "relocation_bytes": cmp_res["relocation_bytes"],
            "non_relocation_diffs": cmp_res["non_relocation_diffs"],
            "relocation_qualified": cmp_res["relocation_qualified"],
            "relocations": rel_rows,
        })

    bodies_bytes = bytes(bodies_buf)
    (PACKET_DIR / "bodies.bin").write_bytes(bodies_bytes)

    doc = {
        "schema_version": 1,
        "work_item": "RE-001-i3928-core-logic-wave2",
        "issue": 3928,
        "component": "staking",
        "target_release": "115",
        "target_path": TARGET_REL,
        "target_sha256": digest,
        "toolchain": {
            "rustc": "rustc 1.95.0 (59807616e 2026-04-14)",
            "profile": "release (opt-level=3, lto=thin, overflow-checks=true, codegen-units=16, tikv-jemallocator=0.6.0)",
        },
        "bodies_sha256": _sha256(bodies_bytes),
        "summary": {
            "windows": len(records),
            "bytes": sum(r["bytes"] for r in records),
            "raw_equal_windows": sum(1 for r in records if r["raw_equal"]),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "relocation_count": sum(r["relocation_count"] for r in records),
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "relocation_qualified_windows": sum(1 for r in records if r["relocation_qualified"]),
            "non_relocation_diffs": sum(r["non_relocation_diffs"] for r in records),
        },
        "records": records,
    }
    (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote bodies.bin ({len(bodies_bytes)} B) and records.json ({len(records)} FDEs)")


def self_test(rebuild: bool, cargo_target_dir: Path | None) -> None:
    tdata, text_va, text_off, digest = load_target_text()
    doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    if doc["target_sha256"] != digest:
        raise ValueError("records.json target_sha256 mismatch")
    if doc["bodies_sha256"] != _sha256(bodies):
        raise ValueError("bodies.bin SHA-256 mismatch")

    records = doc["records"]
    if len(records) != len(TARGETS):
        raise ValueError(f"Expected {len(TARGETS)} records, got {len(records)}")

    rebuilt = None
    if rebuild:
        if cargo_target_dir is None:
            tmp_dir = Path(tempfile.mkdtemp(prefix="i3928_w2_rebuild_"))
            rebuilt = build_all(tmp_dir, tdata, text_va, text_off)
        else:
            rebuilt = build_all(cargo_target_dir, tdata, text_va, text_off)

    total_bytes = 0
    total_raw = 0
    total_nr = 0
    for r in records:
        src = bodies[r["source_offset"] : r["source_offset"] + r["bytes"]]
        if _sha256(src) != r["source_body_sha256"]:
            raise ValueError("source_body_sha256 mismatch for %s" % r["name"])
        tgt = extract_target_window(tdata, text_va, text_off, r["start"], r["end"])
        if _sha256(tgt) != r["target_body_sha256"]:
            raise ValueError("target_body_sha256 mismatch for %s" % r["name"])
        cmp_res = compare_window(src, tgt, r["relocations"])
        if not cmp_res["relocation_qualified"]:
            raise ValueError("Window %s failed relocation_qualified: %s" % (r["name"], cmp_res))
        if cmp_res["raw_equal_bytes"] != r["raw_equal_bytes"]:
            raise ValueError("raw_equal_bytes mismatch for %s" % r["name"])
        if rebuilt is not None:
            rb = rebuilt[r["name"]]
            if rb["body"] != src:
                raise ValueError("Live rebuild body mismatch for %s" % r["name"])
            rb_rels = [
                (x["offset"], x["width"], x["kind"], x["addend"])
                for x in rb["relocations"]
            ]
            rec_rels = [
                (x["offset"], x["width"], x["kind"], x["addend"])
                for x in r["relocations"]
            ]
            if rb_rels != rec_rels:
                raise ValueError("Live rebuild relocations mismatch for %s" % r["name"])
        total_bytes += cmp_res["bytes"]
        total_raw += cmp_res["raw_equal_bytes"]
        total_nr += cmp_res["non_relocation_diffs"]

    neg_ok = run_negative_controls(records, bodies, tdata, text_va, text_off)
    mode = "rebuild+verify" if rebuild else "verify"
    print(
        f"PASS: {len(records)}/{len(TARGETS)} staking Wave 2 FDEs verified ({mode}), "
        f"{total_bytes} B total, raw_equal={total_raw} B, non_reloc_diffs={total_nr}, "
        f"negative_controls={neg_ok}/6"
    )


EXPECTED_RECORDS_EXACT = {'schema_version': 1, 'work_item': 'RE-001-i3928-core-logic-wave2', 'issue': 3928, 'component': 'staking', 'target_release': '115', 'target_path': 'artifacts/node/115/hl-node', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'toolchain': {'rustc': 'rustc 1.95.0 (59807616e 2026-04-14)', 'profile': 'release (opt-level=3, lto=thin, overflow-checks=true, codegen-units=16, tikv-jemallocator=0.6.0)'}, 'bodies_sha256': '6b4250b883162f44979c04eac7ab258bb7e4192446a9cf4f0b6052c39a336764', 'summary': {'windows': 4, 'bytes': 773, 'raw_equal_windows': 1, 'raw_equal_bytes': 727, 'relocation_count': 12, 'relocation_bytes': 48, 'relocation_qualified_windows': 4, 'non_relocation_diffs': 0}, 'records': [{'name': 'btree_unit_jailing_search_tree', 'id': 'node115-staking-i3928-w2-btree-unit-jailing-search-tree', 'label': 'staking/c_staking/jailing.rs BTreeMap<(), JailingInfo> search_tree (0x35bd510)', 'component': 'staking', 'target': 'node115', 'start': 56349968, 'end': 56350051, 'start_hex': '0x35bd510', 'end_hex': '0x35bd563', 'bytes': 83, 'source_offset': 0, 'source_body_sha256': 'fe0e202dcd84118b11e05556b15c5f564e78f18b78eb95c80cb9ffeb8fd595a9', 'target_body_sha256': 'fe0e202dcd84118b11e05556b15c5f564e78f18b78eb95c80cb9ffeb8fd595a9', 'symbol': '_ZN5alloc11collections5btree6search142_$LT$impl$u20$alloc..collections..btree..node..NodeRef$LT$BorrowType$C$K$C$V$C$alloc..collections..btree..node..marker..LeafOrInternal$GT$$GT$11search_tree17hb6614a09ba9a57d3E', 'boundary_basis': 'Exact node #115 .eh_frame .text FDE matched 100.00% raw-equal (0 relocations) by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=yes)', 'caller_context': 'Called exclusively by 0x3d6e9d0 (c_staking/jailing.rs).', 'raw_equal': True, 'raw_equal_bytes': 83, 'relocation_count': 0, 'relocation_bytes': 0, 'non_relocation_diffs': 0, 'relocation_qualified': True, 'relocations': []}, {'name': 'drop_l1map_into_iter_time', 'id': 'node115-staking-i3928-w2-drop-l1map-into-iter-time', 'label': 'staking/c_staking/jailing.rs drop_in_place<L1MapIntoIter<[u8; 20], Time>> (0x3d8ce70)', 'component': 'staking', 'target': 'node115', 'start': 64540272, 'end': 64540362, 'start_hex': '0x3d8ce70', 'end_hex': '0x3d8ceca', 'bytes': 90, 'source_offset': 83, 'source_body_sha256': 'c3c7677e90b396d4c56f8bed76c89e528ba90185b90c5b93d665b4bc2aaa3a9c', 'target_body_sha256': 'd2148d9947072e9d8d33d15df557069e7ecc96d5624f68abbd41bd7161398070', 'symbol': '_ZN4core3ptr95drop_in_place$LT$base_stub..L1MapIntoIter$LT$$u5b$u8$u3b$$u20$20$u5d$$C$base_stub..Time$GT$$GT$17hc4cb80f84f36d1ccE', 'boundary_basis': 'Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)', 'caller_context': 'Called exclusively by 0x3d6f520 (c_staking/jailing.rs).', 'raw_equal': False, 'raw_equal_bytes': 82, 'relocation_count': 2, 'relocation_bytes': 8, 'non_relocation_diffs': 0, 'relocation_qualified': True, 'relocations': [{'offset': 43, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx'}, {'offset': 71, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h8a3c98efdf8fe539E.llvm.11085387630892917247'}]}, {'name': 'drop_l1map_unit_jailing', 'id': 'node115-staking-i3928-w2-drop-l1map-unit-jailing', 'label': 'staking/c_staking/jailing.rs drop_in_place<L1Map<(), JailingInfo>> (0x36d5620)', 'component': 'staking', 'target': 'node115', 'start': 57497120, 'end': 57497228, 'start_hex': '0x36d5620', 'end_hex': '0x36d568c', 'bytes': 108, 'source_offset': 173, 'source_body_sha256': '52c69b94c2694e768497c19f7bd90d376631693849afad5550927fc3b5c516c0', 'target_body_sha256': '7f84672c8c0ffc85dda472029ce62626fad24f259361379dbe21c9b3051397dd', 'symbol': '_ZN4core3ptr78drop_in_place$LT$base_stub..L1Map$LT$$LP$$RP$$C$base_stub..JailingInfo$GT$$GT$17he2b5e1fafebb16f7E', 'boundary_basis': 'Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)', 'caller_context': 'Called exclusively by 0x3676a30 (c_staking/jailing.rs).', 'raw_equal': False, 'raw_equal_bytes': 90, 'relocation_count': 5, 'relocation_bytes': 20, 'non_relocation_diffs': 0, 'relocation_qualified': True, 'relocations': [{'offset': 26, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hfc91112e85e83983E'}, {'offset': 34, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hf1ec044efefa7fc0E'}, {'offset': 63, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx'}, {'offset': 96, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx'}, {'offset': 104, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume'}]}, {'name': 'vd_bsearch_32_u64', 'id': 'node115-staking-i3928-w2-vd-bsearch-32-u64', 'label': 'staking.rs VecDeque<([u8; 32], u64)>::binary_search_by (0x455abb0)', 'component': 'staking', 'target': 'node115', 'start': 72723376, 'end': 72723868, 'start_hex': '0x455abb0', 'end_hex': '0x455ad9c', 'bytes': 492, 'source_offset': 281, 'source_body_sha256': '5fbd57e0ec15a0e4ae625246c1d92eb8d4b6f1f6193712b745716aa9a854c85a', 'target_body_sha256': 'df472f316049c94d23c431beecba7752d3a4b6ecadc6bae90d7d35b5339b5b98', 'symbol': '_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by17hc793256caadee12bE', 'boundary_basis': 'Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 ThinLTO jemalloc clean-room rebuild (opt-level=3, overflow-checks=yes, tikv-jemallocator=0.6.0)', 'caller_context': 'Called exclusively by 0x4351520 (l1/src/staking.rs).', 'raw_equal': False, 'raw_equal_bytes': 472, 'relocation_count': 5, 'relocation_bytes': 20, 'non_relocation_diffs': 0, 'relocation_qualified': True, 'relocations': [{'offset': 68, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': 'memcmp'}, {'offset': 189, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': 'memcmp'}, {'offset': 281, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': 'memcmp'}, {'offset': 400, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': 'memcmp'}, {'offset': 445, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': 'memcmp'}]}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main() -> None:
    _exact_packet_check()
    parser = argparse.ArgumentParser(description="Verify RE-001-i3928-core-logic-wave2")
    parser.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin + records.json")
    parser.add_argument("--self-test", action="store_true", help="Verify packet + 6 negative controls")
    parser.add_argument("--rebuild", action="store_true", help="Also run live cargo +1.95.0 rebuild")
    parser.add_argument("--target-dir", type=Path, default=None, help="Optional Cargo target dir")
    args = parser.parse_args()

    if args.write:
        tdir = args.target_dir or (ROOT / "work" / "i3928-wave2-target")
        write_packet(tdir)
    if args.self_test or not args.write:
        self_test(rebuild=args.rebuild, cargo_target_dir=args.target_dir)


if __name__ == "__main__":
    main()
