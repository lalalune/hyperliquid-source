#!/usr/bin/env python3
"""Verify RE-006 node #115 orderbook FDE wave 3 (36 Book::serialize + field serializer FDEs)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index
import fde_extents

# 36 complete first-party orderbook Book::serialize + Book field serializer FDEs on #115
TARGETS = [
    # Book::serialize owned (StructMapConfig<DefaultConfig>, Vec<u8>) — 4 x 1,007 B
    ("node115-re006-obw3-23f7e60", 0x23f7e60, 1007, "Book::serialize (owned Vec<u8>, Perp/BookOrders newtype, 0x23f7e60)", ["SideMap", "BookOrders", "bod", "asset"]),
    ("node115-re006-obw3-23f8250", 0x23f8250, 1007, "Book::serialize (owned Vec<u8>, Perp/BookOrders newtype, 0x23f8250)", ["SideMap", "BookOrders", "bod", "asset"]),
    ("node115-re006-obw3-5914390", 0x5914390, 1007, "Book::serialize (owned Vec<u8>, Perp/BookOrders newtype, 0x5914390)", ["SideMap", "BookOrders", "bod", "asset"]),
    ("node115-re006-obw3-5914a90", 0x5914a90, 1007, "Book::serialize (owned Vec<u8>, Perp/BookOrders newtype, 0x5914a90)", ["SideMap", "BookOrders", "bod", "asset"]),
    # Book::serialize borrowed (&mut Vec<u8>) — 4 x 638 B
    ("node115-re006-obw3-23f7960", 0x23f7960, 638, "Book::serialize (borrowed &mut Vec<u8>, BookOrders newtype, 0x23f7960)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    ("node115-re006-obw3-23f7be0", 0x23f7be0, 638, "Book::serialize (borrowed &mut Vec<u8>, BookOrders newtype, 0x23f7be0)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    ("node115-re006-obw3-5913e10", 0x5913e10, 638, "Book::serialize (borrowed &mut Vec<u8>, BookOrders newtype, 0x5913e10)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    ("node115-re006-obw3-5914e80", 0x5914e80, 638, "Book::serialize (borrowed &mut Vec<u8>, BookOrders newtype, 0x5914e80)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    # Book::serialize direct bod (OrderSlab direct) owned — 2 x 995 B
    ("node115-re006-obw3-38cd250", 0x38cd250, 995, "Book::serialize (owned Vec<u8>, direct OrderSlab bod, 0x38cd250)", ["SideMap", "bod", "asset"]),
    ("node115-re006-obw3-38cdbb0", 0x38cdbb0, 995, "Book::serialize (owned Vec<u8>, direct OrderSlab bod, 0x38cdbb0)", ["SideMap", "bod", "asset"]),
    # Book::serialize direct bod (OrderSlab direct) borrowed — 2 x 626 B
    ("node115-re006-obw3-38ccfd0", 0x38ccfd0, 626, "Book::serialize (borrowed &mut Vec<u8>, direct OrderSlab bod, 0x38ccfd0)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    ("node115-re006-obw3-38cd640", 0x38cd640, 626, "Book::serialize (borrowed &mut Vec<u8>, direct OrderSlab bod, 0x38cd640)", ["halfs", "SideMap", "oid_to_key", "cloid_tracker"]),
    # Book::user_states serialize_field owned (inline "user_states" immediates, 0x70 stride HybridMap) — 6 x 412 B
    ("node115-re006-obw3-2458a90", 0x2458a90, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x2458a90)", []),
    ("node115-re006-obw3-2459390", 0x2459390, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x2459390)", []),
    ("node115-re006-obw3-3919ea0", 0x3919ea0, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x3919ea0)", []),
    ("node115-re006-obw3-391a240", 0x391a240, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x391a240)", []),
    ("node115-re006-obw3-59d84f0", 0x59d84f0, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x59d84f0)", []),
    ("node115-re006-obw3-59d9420", 0x59d9420, 412, "Book::user_states Compound::serialize_field (owned Vec<u8>, 0x59d9420)", []),
    # Book::user_states serialize_field borrowed — 6 x 286 B
    ("node115-re006-obw3-24588e0", 0x24588e0, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x24588e0)", ["user_states"]),
    ("node115-re006-obw3-2459ca0", 0x2459ca0, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x2459ca0)", ["user_states"]),
    ("node115-re006-obw3-391a120", 0x391a120, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x391a120)", ["user_states"]),
    ("node115-re006-obw3-391b540", 0x391b540, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x391b540)", ["user_states"]),
    ("node115-re006-obw3-59d88a0", 0x59d88a0, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x59d88a0)", ["user_states"]),
    ("node115-re006-obw3-59d9190", 0x59d9190, 286, "Book::user_states Compound::serialize_field (borrowed &mut Vec<u8>, 0x59d9190)", ["user_states"]),
    # Book::last_trade_px serialize_field owned — 3 x 258 B
    ("node115-re006-obw3-2458740", 0x2458740, 258, "Book::last_trade_px Compound::serialize_field (owned Vec<u8>, 0x2458740)", []),
    ("node115-re006-obw3-3918b30", 0x3918b30, 258, "Book::last_trade_px Compound::serialize_field (owned Vec<u8>, 0x3918b30)", []),
    ("node115-re006-obw3-59d8160", 0x59d8160, 258, "Book::last_trade_px Compound::serialize_field (owned Vec<u8>, 0x59d8160)", []),
    # Book::last_trade_px serialize_field borrowed — 3 x 145 B
    ("node115-re006-obw3-2459530", 0x2459530, 145, "Book::last_trade_px Compound::serialize_field (borrowed &mut Vec<u8>, 0x2459530)", ["last_trade_px"]),
    ("node115-re006-obw3-391b4a0", 0x391b4a0, 145, "Book::last_trade_px Compound::serialize_field (borrowed &mut Vec<u8>, 0x391b4a0)", ["last_trade_px"]),
    ("node115-re006-obw3-59d8f50", 0x59d8f50, 145, "Book::last_trade_px Compound::serialize_field (borrowed &mut Vec<u8>, 0x59d8f50)", ["last_trade_px"]),
    # Book::total_sz serialize_field owned — 3 x 243 B
    ("node115-re006-obw3-2458370", 0x2458370, 243, "Book::total_sz Compound::serialize_field (owned Vec<u8>, 0x2458370)", []),
    ("node115-re006-obw3-3918c40", 0x3918c40, 243, "Book::total_sz Compound::serialize_field (owned Vec<u8>, 0x3918c40)", []),
    ("node115-re006-obw3-59d8dc0", 0x59d8dc0, 243, "Book::total_sz Compound::serialize_field (owned Vec<u8>, 0x59d8dc0)", []),
    # Book::total_sz serialize_field borrowed — 3 x 145 B
    ("node115-re006-obw3-2458020", 0x2458020, 145, "Book::total_sz Compound::serialize_field (borrowed &mut Vec<u8>, 0x2458020)", ["total_sz"]),
    ("node115-re006-obw3-3919290", 0x3919290, 145, "Book::total_sz Compound::serialize_field (borrowed &mut Vec<u8>, 0x3919290)", ["total_sz"]),
    ("node115-re006-obw3-59d95c0", 0x59d95c0, 145, "Book::total_sz Compound::serialize_field (borrowed &mut Vec<u8>, 0x59d95c0)", ["total_sz"]),
]


def parse_obj(path: Path):
    b = path.read_bytes()
    if len(b) < 64 or b[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 58)
    shs = [struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shs[e_shstrndx][4]

    def gstr(off, idx):
        end = b.index(0, off + idx)
        return b[off + idx : end].decode("utf-8", "replace")

    names = [gstr(shstr_off, s[0]) for s in shs]
    relas = {}
    for i, s in enumerate(shs):
        if s[1] == 4:
            tgt = s[7]
            ents = []
            for o in range(s[4], s[4] + s[5], s[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, o)
                ents.append({"offset": r_off, "width": 4, "kind": r_info & 0xFFFFFFFF, "addend": r_add})
            relas[tgt] = ents
    out = []
    for i, s in enumerate(shs):
        if s[1] == 1 and (s[2] & 4) and names[i].startswith(".text."):
            body = b[s[4] : s[4] + s[5]]
            out.append((names[i], body, relas.get(i, [])))
    return out


def build_harness():
    lock_txt = (PACKET_DIR / "harness" / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise RuntimeError("RR-03 violation: registry+ found in harness/Cargo.lock")
    with tempfile.TemporaryDirectory(prefix="obw3_home_") as thome, tempfile.TemporaryDirectory(prefix="obw3_tgt_") as ttgt:
        env = dict(os.environ)
        env["CARGO_HOME"] = thome
        env["CARGO_TARGET_DIR"] = ttgt
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
             "--manifest-path", str(PACKET_DIR / "harness" / "Cargo.toml")],
            check=True, env=env, cwd=str(ROOT), capture_output=True, text=True,
        )
        deps = Path(ttgt) / "release" / "deps"
        objs = sorted(deps.glob("orderbook_rmp_wave3-*.orderbook_rmp_wave3.*.rcgu.o"))
        objs = [o for o in objs if not o.name.endswith(".rcgu.o.rcgu.o")]
        cands = []
        for o in objs:
            cands.extend(parse_obj(o))
        return cands


def load_target(target_path: Path):
    data = target_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != TARGET_SHA256:
        raise RuntimeError(f"Target digest mismatch: {sha} != {TARGET_SHA256}")
    secs = {s["name"]: s for s in elf_index.sections(data)}
    _, fdes = fde_extents.eh_frame_records(data)
    fde_map = {f["start"]: f["end"] for f in fdes}
    return data, secs, fde_map


def generate_packet(target_path: Path):
    data, secs, fde_map = load_target(target_path)
    ttext = secs[".text"]
    tva, toff = ttext["address"], ttext["offset"]
    cands = build_harness()

    # Deduplicate compiled bodies into bodies.bin
    body_buf = bytearray()
    body_index = {}
    records = []
    tot_bytes = 0
    tot_raw = 0

    for wid, va, sz, label, exp_strs in TARGETS:
        if fde_map.get(va) != va + sz:
            raise RuntimeError(f"{wid}: FDE mismatch at {hex(va)}: expected {hex(va+sz)}, got {fde_map.get(va)}")
        tbody = data[toff + (va - tva) : toff + (va - tva) + sz]
        matched = None
        for nm, body, rs in cands:
            if len(body) != sz:
                continue
            res = byte_progress.compare(body, tbody, rs)
            if not res["non_relocation_difference_offsets"]:
                matched = (nm, body, rs, res)
                break
        if matched is None:
            raise RuntimeError(f"No zero-diff match found for {wid} ({hex(va)}, {sz} B)")
        nm, body, rs, res = matched
        bsha = hashlib.sha256(body).hexdigest()
        if bsha not in body_index:
            body_index[bsha] = (len(body_buf), len(body))
            body_buf.extend(body)
        boff, blen = body_index[bsha]
        tot_bytes += sz
        tot_raw += res["raw_equal_bytes"]
        records.append({
            "id": wid,
            "component": "orderbook",
            "start": va,
            "end": va + sz,
            "length": sz,
            "label": label,
            "symbol": nm,
            "body_offset": boff,
            "body_length": blen,
            "body_sha256": bsha,
            "source_offset": boff,
            "source_body_sha256": bsha,
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_count": len(rs),
            "relocations": [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rs],
            "expected_rodata_strings": exp_strs,
        })

    (PACKET_DIR / "bodies.bin").write_bytes(bytes(body_buf))
    doc = {
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "orderbook",
        "work_item": "RE-006-node115-orderbook-fde-wave3",
        "compiler": "rustc 1.95.0 (x86_64-unknown-linux-gnu, opt-level=3, overflow-checks=true, lto=thin)",
        "bodies_sha256": hashlib.sha256(bytes(body_buf)).hexdigest(),
        "total_windows": len(records),
        "total_bytes": tot_bytes,
        "total_raw_equal_bytes": tot_raw,
        "records": records,
    }
    (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"GENERATED: windows={len(records)}/{len(TARGETS)}, bytes={tot_bytes}, raw_equal={tot_raw}, unique_bodies={len(body_index)}, bodies_bin={len(body_buf)} B")


def verify_records(records_doc, bodies_bytes, data, secs, fde_map):
    if records_doc.get("target_sha256") != TARGET_SHA256:
        raise RuntimeError("records.json target_sha256 mismatch")
    if hashlib.sha256(bodies_bytes).hexdigest() != records_doc.get("bodies_sha256"):
        raise RuntimeError("bodies.bin sha256 mismatch")
    ttext = secs[".text"]
    tva, toff = ttext["address"], ttext["offset"]
    seen = set()
    tot_b = 0
    tot_raw = 0
    for rec in records_doc["records"]:
        va, end = rec["start"], rec["end"]
        if va in seen:
            raise RuntimeError(f"Duplicate start VA {hex(va)}")
        seen.add(va)
        if fde_map.get(va) != end:
            raise RuntimeError(f"{hex(va)}: FDE mismatch {fde_map.get(va)} != {end}")
        body = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
        if hashlib.sha256(body).hexdigest() != rec["body_sha256"]:
            raise RuntimeError(f"{rec["id"]}: body_sha256 mismatch")
        if rec.get("source_offset") != rec["body_offset"] or rec.get("source_body_sha256") != rec["body_sha256"]:
            raise RuntimeError(f"{rec["id"]}: source_offset/source_body_sha256 mismatch")
        tbody = data[toff + (va - tva) : toff + (end - tva)]
        res = byte_progress.compare(body, tbody, rec["relocations"])
        if res["non_relocation_difference_offsets"]:
            raise RuntimeError(f"{rec["id"]}: non-relocation diffs: {res["non_relocation_difference_offsets"][:5]}")
        if res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise RuntimeError(f"{rec["id"]}: raw_equal_bytes mismatch")
        tot_b += end - va
        tot_raw += res["raw_equal_bytes"]
    if len(seen) != len(TARGETS):
        raise RuntimeError(f"Expected {len(TARGETS)} windows, verified {len(seen)}")
    return tot_b, tot_raw


def run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map):
    rejected = 0
    # 1. Single-byte non-relocation body flip
    bad_bodies = bytearray(bodies_bytes)
    rec0 = records_doc["records"][0]
    rel_set = {o for r in rec0["relocations"] for o in range(r["offset"], r["offset"] + r["width"])}
    flip_off = next(i for i in range(rec0["body_length"]) if i not in rel_set)
    bad_bodies[rec0["body_offset"] + flip_off] ^= 0xFF
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["bodies_sha256"] = hashlib.sha256(bytes(bad_bodies)).hexdigest()
    bad_doc["records"][0]["body_sha256"] = hashlib.sha256(
        bytes(bad_bodies[rec0["body_offset"] : rec0["body_offset"] + rec0["body_length"]])
    ).hexdigest()
    bad_doc["records"][0]["source_body_sha256"] = bad_doc["records"][0]["body_sha256"]
    try:
        verify_records(bad_doc, bytes(bad_bodies), data, secs, fde_map)
        raise AssertionError("Control 1 failed to reject non-reloc byte flip")
    except RuntimeError:
        rejected += 1

    # 2. Truncated FDE end boundary
    bad_doc2 = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc2["records"][0]["end"] -= 1
    try:
        verify_records(bad_doc2, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 2 failed to reject truncated FDE")
    except RuntimeError:
        rejected += 1

    # 3. Dropped relocation entry
    bad_doc3 = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc3["records"][0]["relocations"] = bad_doc3["records"][0]["relocations"][1:]
    try:
        verify_records(bad_doc3, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 3 failed to reject missing relocation")
    except RuntimeError:
        rejected += 1

    # 4. Wrong target digest
    bad_doc4 = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc4["target_sha256"] = "0" * 64
    try:
        verify_records(bad_doc4, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 4 failed to reject wrong target digest")
    except RuntimeError:
        rejected += 1

    # 5. Swapped window start VA
    bad_doc5 = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc5["records"][0]["start"], bad_doc5["records"][1]["start"] = (
        bad_doc5["records"][1]["start"], bad_doc5["records"][0]["start"]
    )
    try:
        verify_records(bad_doc5, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 5 failed to reject swapped start VA")
    except RuntimeError:
        rejected += 1

    # 6. Duplicate window VA
    bad_doc6 = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc6["records"][1]["start"] = bad_doc6["records"][0]["start"]
    bad_doc6["records"][1]["end"] = bad_doc6["records"][0]["end"]
    try:
        verify_records(bad_doc6, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 6 failed to reject duplicate window")
    except RuntimeError:
        rejected += 1

    return rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--target", default=str(ROOT / TARGET_REL))
    args = ap.parse_args()

    target_path = Path(args.target)
    if args.generate:
        generate_packet(target_path)
        return

    data, secs, fde_map = load_target(target_path)
    records_doc = json.loads((PACKET_DIR / "records.json").read_text())
    bodies_bytes = (PACKET_DIR / "bodies.bin").read_bytes()
    tot_b, tot_raw = verify_records(records_doc, bodies_bytes, data, secs, fde_map)

    if args.rebuild:
        cands = build_harness()
        for rec in records_doc["records"]:
            stored = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
            ok = any(
                body == stored
                and [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rs]
                == rec["relocations"]
                for _, body, rs in cands
            )
            if not ok:
                raise RuntimeError(f"Rebuild did not reproduce {rec["id"]} byte-for-byte with identical relocations")

    controls = 0
    if args.self_test:
        controls = run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map)

    lock_txt = (PACKET_DIR / "harness" / "Cargo.lock").read_text()
    reg_deps = lock_txt.count("registry+")
    if reg_deps != 0:
        raise RuntimeError(f"RR-03 violation: {reg_deps} registry+ entries")

    print(
        f"PASS: windows={len(records_doc["records"])}/{len(TARGETS)}, "
        f"bytes={tot_b}, raw_equal={tot_raw}, non_reloc_diffs=0, "
        f"registry_deps={reg_deps}, controls={controls}/6 rejected"
    )


if __name__ == "__main__":
    main()
