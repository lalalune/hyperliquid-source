#!/usr/bin/env python3
"""Offline builder, verifier, and negative-control suite for RE-006-node115-orderbook-fde-wave2.

Targets 21 complete first-party orderbook rmp_serde::Serialize FDEs (+13,703 B, 0 non-relocation diffs)
in Linux x86-64 node #115 (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  - OrderSlab::serialize owned Vec<u8> (6 x 672 B = 4,032 B)
  - OrderSlab::serialize borrowed &mut Vec<u8> (6 x 383 B = 2,298 B)
  - DbOrderWithPriority::serialize owned Vec<u8> (1 x 594 B) + borrowed (1 x 493 B)
  - TwapTracker::serialize owned Vec<u8> (3 x 1,074 B = 3,222 B)
  - TwapTracker::serialize borrowed &mut Vec<u8> (4 x 766 B = 3,064 B)
"""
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

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    # OrderSlab::serialize owned (6 x 672 B)
    (0x24043a0, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-24043a0",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 1 (0x24043a0)", []),
    (0x2404640, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-2404640",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 2 (0x2404640)", []),
    (0x4218340, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-4218340",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 3 (0x4218340)", []),
    (0x42185e0, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-42185e0",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 4 (0x42185e0)", []),
    (0x591d300, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-591d300",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 5 (0x591d300)", []),
    (0x591d5a0, 672, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-owned-591d5a0",
     "l1/book OrderSlab::serialize owned Vec<u8> rmp_serde copy 6 (0x591d5a0)", []),
    # OrderSlab::serialize borrowed (6 x 383 B)
    (0x24040a0, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-24040a0",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 1 (0x24040a0)", []),
    (0x2404220, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-2404220",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 2 (0x2404220)", []),
    (0x42181c0, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-42181c0",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 3 (0x42181c0)", []),
    (0x4218ab0, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-4218ab0",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 4 (0x4218ab0)", []),
    (0x591d180, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-591d180",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 5 (0x591d180)", []),
    (0x591d840, 383, "SlabWire", "node115-fp-i3915-ob-w2-orderslab-borr-591d840",
     "l1/book OrderSlab::serialize borrowed &mut Vec<u8> rmp_serde copy 6 (0x591d840)", []),
    # DbOrderWithPriority::serialize owned (594 B) + borrowed (493 B)
    (0x23f7170, 594, "DbOrderWithPriority", "node115-fp-i3915-ob-w2-dborder-owned-23f7170",
     "l1/book DbOrderWithPriority::serialize owned Vec<u8> rmp_serde (0x23f7170)", []),
    (0x23f73d0, 493, "DbOrderWithPriority", "node115-fp-i3915-ob-w2-dborder-borr-23f73d0",
     "l1/book DbOrderWithPriority::serialize borrowed &mut Vec<u8> rmp_serde (0x23f73d0)",
     ["dbOrder", "priorityRate"]),
    # TwapTracker::serialize owned (3 x 1,074 B)
    (0x2d296a0, 1074, "TwapTrackerWire", "node115-fp-i3915-ob-w2-twap-owned-2d296a0",
     "l1/book TwapTracker::serialize owned Vec<u8> rmp_serde local-map copy (0x2d296a0)",
     ["user_to_id_to_state", "user_to_id_to_waiting"]),
    (0x38c8100, 1074, "TwapTrackerExt", "node115-fp-i3915-ob-w2-twap-owned-38c8100",
     "l1/book TwapTracker::serialize owned Vec<u8> rmp_serde ext-map copy 1 (0x38c8100)",
     ["user_to_id_to_state", "user_to_id_to_waiting"]),
    (0x5a0c6a0, 1074, "TwapTrackerExt", "node115-fp-i3915-ob-w2-twap-owned-5a0c6a0",
     "l1/book TwapTracker::serialize owned Vec<u8> rmp_serde ext-map copy 2 (0x5a0c6a0)",
     ["user_to_id_to_state", "user_to_id_to_waiting"]),
    # TwapTracker::serialize borrowed (4 x 766 B)
    (0x2d28e70, 766, "TwapTrackerWire", "node115-fp-i3915-ob-w2-twap-borr-2d28e70",
     "l1/book TwapTracker::serialize borrowed &mut Vec<u8> rmp_serde local-map copy (0x2d28e70)",
     ["running_heap", "user_to_id_to_state", "user_to_id_to_waiting"]),
    (0x38c7bd0, 766, "TwapTrackerExt", "node115-fp-i3915-ob-w2-twap-borr-38c7bd0",
     "l1/book TwapTracker::serialize borrowed &mut Vec<u8> rmp_serde ext-map copy 1 (0x38c7bd0)",
     ["running_heap", "user_to_id_to_state", "user_to_id_to_waiting"]),
    (0x38c8540, 766, "TwapTrackerExt", "node115-fp-i3915-ob-w2-twap-borr-38c8540",
     "l1/book TwapTracker::serialize borrowed &mut Vec<u8> rmp_serde ext-map copy 2 (0x38c8540)",
     ["running_heap", "user_to_id_to_state", "user_to_id_to_waiting"]),
    (0x5a0d240, 766, "TwapTrackerExt", "node115-fp-i3915-ob-w2-twap-borr-5a0d240",
     "l1/book TwapTracker::serialize borrowed &mut Vec<u8> rmp_serde ext-map copy 3 (0x5a0d240)",
     ["running_heap", "user_to_id_to_state", "user_to_id_to_waiting"]),
]


def parse_obj(path: Path):
    b = path.read_bytes()
    if len(b) < 64 or b[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 58)
    shs = [struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shs[e_shstrndx][4]

    def name_of(off):
        return b[shstr_off + off : b.index(0, shstr_off + off)].decode()

    symtab = None
    strtab_off = None
    for s in shs:
        if s[1] == 2:
            symtab = s
            strtab_off = shs[s[6]][4]
            break

    def sym_name(idx):
        if symtab is None:
            return ""
        st_name = struct.unpack_from("<I", b, symtab[4] + idx * 24)[0]
        return b[strtab_off + st_name : b.index(0, strtab_off + st_name)].decode(errors="replace")

    relas = {s[7]: s for s in shs if s[1] == 4}
    out = []
    for i, s in enumerate(shs):
        nm = name_of(s[0])
        if not nm.startswith(".text."):
            continue
        if not any(k in nm for k in ("SlabWire", "DbOrderWithPriority", "TwapTracker")):
            continue
        if "serialize" not in nm:
            continue
        body = b[s[4] : s[4] + s[5]]
        rs = []
        if i in relas:
            rs_sec = relas[i]
            for off in range(rs_sec[4], rs_sec[4] + rs_sec[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, off)
                r_type = r_info & 0xFFFFFFFF
                r_sym = r_info >> 32
                rs.append({
                    "offset": r_off,
                    "width": 4,
                    "kind": r_type,
                    "addend": r_add,
                    "symbol": sym_name(r_sym),
                })
        out.append((nm, body, rs))
    return out


def build_harness():
    lock_txt = (PACKET_DIR / "harness" / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise RuntimeError("RR-03 violation: registry+ found in harness/Cargo.lock")
    with tempfile.TemporaryDirectory(prefix="obw2_home_") as thome, tempfile.TemporaryDirectory(prefix="obw2_tgt_") as ttgt:
        env = dict(os.environ)
        env["CARGO_HOME"] = thome
        env["CARGO_TARGET_DIR"] = ttgt
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
             "--manifest-path", str(PACKET_DIR / "harness" / "Cargo.toml")],
            check=True, env=env, cwd=str(ROOT), capture_output=True, text=True,
        )
        deps = Path(ttgt) / "release" / "deps"
        objs = sorted(deps.glob("orderbook_rmp_wave2-*.orderbook_rmp_wave2.*.rcgu.o"))
        objs = [o for o in objs if not o.name.endswith(".rcgu.o.rcgu.o")]
        cands = []
        for o in objs:
            for nm, body, rs in parse_obj(o):
                cands.append((nm, body, rs))
        return cands


def load_target(target_path: Path):
    data = target_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != TARGET_SHA:
        raise RuntimeError(f"Target SHA mismatch: got {sha}, expected {TARGET_SHA}")
    secs = {s["name"]: s for s in sections(data)}
    _, fdes = eh_frame_records(data)
    fde_map = {f["start"]: f["end"] for f in fdes}
    return data, secs, fde_map


def check_relocation_targets(va, tbody, rels, secs, fde_map, data, expected_strings):
    ro = secs[".rodata"]
    ro_lo, ro_hi, ro_off = ro["address"], ro["address"] + ro["size"], ro["offset"]
    ro_snippets = []
    for r in rels:
        off = r["offset"]
        disp = struct.unpack_from("<i", tbody, off)[0]
        dest = va + off + 4 + disp
        if r["kind"] == 4:  # PLT32 call
            if dest not in fde_map:
                raise RuntimeError(f"{hex(va)}+{off}: PLT32 target {hex(dest)} is not a #115 .eh_frame FDE start")
        elif r["kind"] == 2:  # PC32 rodata
            if not (ro_lo <= dest < ro_hi):
                raise RuntimeError(f"{hex(va)}+{off}: PC32 target {hex(dest)} outside .rodata")
            ro_snippets.append(data[ro_off + (dest - ro_lo) : ro_off + (dest - ro_lo) + 48])
    joined = b"".join(ro_snippets)
    for exp in expected_strings:
        if exp.encode() not in joined:
            raise RuntimeError(f"{hex(va)}: expected .rodata string {exp!r} not referenced by PC32 relocations")


def write_evidence():
    data, secs, fde_map = load_target(ROOT / TARGET_REL)
    ttext = secs[".text"]
    tva, toff = ttext["address"], ttext["offset"]
    cands = build_harness()

    # Deduplicate compiled shapes stored in bodies.bin
    blob = bytearray()
    shape_map = {}
    records = []
    for va, sz, sym_hint, wid, label, exp_strs in SPECS:
        if fde_map.get(va) != va + sz:
            raise RuntimeError(f"{hex(va)}: FDE extent mismatch {fde_map.get(va)} != {va + sz}")
        tbody = data[toff + (va - tva) : toff + (va - tva) + sz]
        matched = None
        for nm, body, rs in cands:
            if len(body) != sz or sym_hint not in nm:
                continue
            res = compare(body, tbody, rs)
            if not res["non_relocation_difference_offsets"]:
                matched = (nm, body, rs, res)
                break
        if matched is None:
            raise RuntimeError(f"No zero-diff compiled match for {wid} ({hex(va)}, {sz} B, {sym_hint})")
        nm, body, rs, res = matched
        check_relocation_targets(va, tbody, rs, secs, fde_map, data, exp_strs)
        bsha = hashlib.sha256(body).hexdigest()
        if bsha not in shape_map:
            shape_map[bsha] = (len(blob), len(body))
            blob.extend(body)
        boff, blen = shape_map[bsha]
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

    (PACKET_DIR / "bodies.bin").write_bytes(bytes(blob))
    out_doc = {
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "component": "orderbook",
        "work_item": "RE-006-node115-orderbook-fde-wave2",
        "compiler": "rustc +1.95.0 --release --offline --locked (lto=thin, overflow-checks=true, 0 registry deps)",
        "bodies_sha256": hashlib.sha256(bytes(blob)).hexdigest(),
        "total_windows": len(records),
        "total_bytes": sum(r["length"] for r in records),
        "total_raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "records": records,
    }
    (PACKET_DIR / "records.json").write_text(json.dumps(out_doc, indent=2, sort_keys=True) + "\n")
    print(f"WROTE {len(records)} records, {out_doc['total_bytes']} B (raw_eq={out_doc['total_raw_equal_bytes']} B), bodies.bin={len(blob)} B")


def verify_records(records_doc, bodies_bytes, data, secs, fde_map):
    if records_doc["target_sha256"] != TARGET_SHA:
        raise RuntimeError("records.json target_sha256 mismatch")
    if hashlib.sha256(bodies_bytes).hexdigest() != records_doc["bodies_sha256"]:
        raise RuntimeError("bodies.bin sha256 mismatch")
    ttext = secs[".text"]
    tva, toff = ttext["address"], ttext["offset"]
    seen = set()
    tot_b = tot_raw = 0
    for rec in records_doc["records"]:
        va, end = rec["start"], rec["end"]
        sz = end - va
        if va in seen:
            raise RuntimeError(f"Duplicate start VA {hex(va)}")
        seen.add(va)
        if fde_map.get(va) != end:
            raise RuntimeError(f"{hex(va)}: FDE mismatch {fde_map.get(va)} != {end}")
        body = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
        if hashlib.sha256(body).hexdigest() != rec["body_sha256"]:
            raise RuntimeError(f"{rec['id']}: body_sha256 mismatch")
        tbody = data[toff + (va - tva) : toff + (end - tva)]
        res = compare(body, tbody, rec["relocations"])
        if res["non_relocation_difference_offsets"]:
            raise RuntimeError(f"{rec['id']}: non-reloc diffs {res['non_relocation_difference_offsets'][:8]}")
        if res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise RuntimeError(f"{rec['id']}: raw_equal_bytes drift")
        check_relocation_targets(va, tbody, rec["relocations"], secs, fde_map, data, rec["expected_rodata_strings"])
        tot_b += sz
        tot_raw += res["raw_equal_bytes"]
    return len(seen), tot_b, tot_raw


def run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map):
    controls = 0
    # 1. Single-byte flip in compiled body (byte 0)
    bad_bodies = bytearray(bodies_bytes)
    bad_bodies[0] ^= 0xFF
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["bodies_sha256"] = hashlib.sha256(bytes(bad_bodies)).hexdigest()
    bad_doc["records"][0]["body_sha256"] = hashlib.sha256(bytes(bad_bodies[:bad_doc["records"][0]["body_length"]])).hexdigest()
    try:
        verify_records(bad_doc, bytes(bad_bodies), data, secs, fde_map)
        raise AssertionError("Control 1 failed to reject byte flip")
    except RuntimeError:
        controls += 1

    # 2. Wrong target SHA-256
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["target_sha256"] = "0" * 64
    try:
        verify_records(bad_doc, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 2 failed to reject wrong target SHA")
    except RuntimeError:
        controls += 1

    # 3. Shifted start VA (+1)
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["records"][0]["start"] += 1
    try:
        verify_records(bad_doc, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 3 failed to reject shifted FDE start")
    except RuntimeError:
        controls += 1

    # 4. Dropped relocation
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["records"][0]["relocations"] = bad_doc["records"][0]["relocations"][1:]
    try:
        verify_records(bad_doc, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 4 failed to reject dropped relocation")
    except RuntimeError:
        controls += 1

    # 5. Wrong expected .rodata string
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["records"][13]["expected_rodata_strings"] = ["bogusFieldName"]
    try:
        verify_records(bad_doc, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 5 failed to reject wrong .rodata string")
    except RuntimeError:
        controls += 1

    # 6. Corrupted bodies_sha256
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["bodies_sha256"] = "f" * 64
    try:
        verify_records(bad_doc, bodies_bytes, data, secs, fde_map)
        raise AssertionError("Control 6 failed to reject corrupted bodies_sha256")
    except RuntimeError:
        controls += 1

    return controls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.write:
        write_evidence()
        return

    data, secs, fde_map = load_target(ROOT / TARGET_REL)
    records_doc = json.loads((PACKET_DIR / "records.json").read_text())
    bodies_bytes = (PACKET_DIR / "bodies.bin").read_bytes()

    lock_txt = (PACKET_DIR / "harness" / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise RuntimeError("RR-03 violation: registry+ found in harness/Cargo.lock")

    n, tot_b, tot_raw = verify_records(records_doc, bodies_bytes, data, secs, fde_map)

    if args.rebuild:
        cands = build_harness()
        ttext = secs[".text"]
        tva, toff = ttext["address"], ttext["offset"]
        for rec in records_doc["records"]:
            stored = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
            ok = False
            for nm, body, rs in cands:
                if body == stored:
                    rs_norm = [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rs]
                    if rs_norm == rec["relocations"]:
                        ok = True
                        break
            if not ok:
                raise RuntimeError(f"--rebuild failed to reproduce {rec['id']} bit-for-bit")

    ctrl_str = ""
    if args.self_test:
        c = run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map)
        ctrl_str = f", controls={c}/6 rejected"

    print(f"PASS: windows={n}/21, bytes={tot_b}, raw_equal={tot_raw}, non_reloc_diffs=0, registry_deps=0{ctrl_str}")


if __name__ == "__main__":
    main()
