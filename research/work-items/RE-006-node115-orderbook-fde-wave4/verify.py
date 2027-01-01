#!/usr/bin/env python3
"""Verify RE-006 node #115 orderbook FDE wave 4 (24 TwapState + TwapSpec field FDEs)."""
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

TARGETS = [
    # TwapState::serialize owned (Vec<u8>) — 2 x 806 B
    ("node115-re006-obw4-38c66f0", 0x38c66f0, 806, "TwapState::serialize (owned Vec<u8>, Address newtype, 0x38c66f0)"),
    ("node115-re006-obw4-38c7310", 0x38c7310, 806, "TwapState::serialize (owned Vec<u8>, Address newtype, 0x38c7310)"),
    # TwapState::serialize borrowed (&mut Vec<u8>) — 2 x 603 B
    ("node115-re006-obw4-38c6d60", 0x38c6d60, 603, "TwapState::serialize (borrowed &mut Vec<u8>, Address newtype, 0x38c6d60)"),
    ("node115-re006-obw4-38c7640", 0x38c7640, 603, "TwapState::serialize (borrowed &mut Vec<u8>, Address newtype, 0x38c7640)"),
    # TwapState::E (executed notional) Compound::serialize_field owned — 3 x 224 B
    ("node115-re006-obw4-2e47ac0", 0x2e47ac0, 224, "TwapState::E Compound::serialize_field (owned Vec<u8>, 0x2e47ac0)"),
    ("node115-re006-obw4-391a040", 0x391a040, 224, "TwapState::E Compound::serialize_field (owned Vec<u8>, 0x391a040)"),
    ("node115-re006-obw4-5aaf290", 0x5aaf290, 224, "TwapState::E Compound::serialize_field (owned Vec<u8>, 0x5aaf290)"),
    # TwapState::E Compound::serialize_field borrowed — 3 x 145 B
    ("node115-re006-obw4-2e47020", 0x2e47020, 145, "TwapState::E Compound::serialize_field (borrowed &mut Vec<u8>, 0x2e47020)"),
    ("node115-re006-obw4-3919b40", 0x3919b40, 145, "TwapState::E Compound::serialize_field (borrowed &mut Vec<u8>, 0x3919b40)"),
    ("node115-re006-obw4-5aaf910", 0x5aaf910, 145, "TwapState::E Compound::serialize_field (borrowed &mut Vec<u8>, 0x5aaf910)"),
    # TwapState::S (executed size) Compound::serialize_field owned — 3 x 224 B
    ("node115-re006-obw4-2e48c60", 0x2e48c60, 224, "TwapState::S Compound::serialize_field (owned Vec<u8>, 0x2e48c60)"),
    ("node115-re006-obw4-39194c0", 0x39194c0, 224, "TwapState::S Compound::serialize_field (owned Vec<u8>, 0x39194c0)"),
    ("node115-re006-obw4-5aaff60", 0x5aaff60, 224, "TwapState::S Compound::serialize_field (owned Vec<u8>, 0x5aaff60)"),
    # TwapState::S Compound::serialize_field borrowed — 3 x 145 B
    ("node115-re006-obw4-2e48540", 0x2e48540, 145, "TwapState::S Compound::serialize_field (borrowed &mut Vec<u8>, 0x2e48540)"),
    ("node115-re006-obw4-3918a90", 0x3918a90, 145, "TwapState::S Compound::serialize_field (borrowed &mut Vec<u8>, 0x3918a90)"),
    ("node115-re006-obw4-5aafe20", 0x5aafe20, 145, "TwapState::S Compound::serialize_field (borrowed &mut Vec<u8>, 0x5aafe20)"),
    # TwapSpec::sp (Option<NonZeroU64> slice px) Compound::serialize_field owned — 3 x 314 B
    ("node115-re006-obw4-2e475a0", 0x2e475a0, 314, "TwapSpec::sp Compound::serialize_field (owned Vec<u8>, 0x2e475a0)"),
    ("node115-re006-obw4-3918950", 0x3918950, 314, "TwapSpec::sp Compound::serialize_field (owned Vec<u8>, 0x3918950)"),
    ("node115-re006-obw4-5ab02c0", 0x5ab02c0, 314, "TwapSpec::sp Compound::serialize_field (owned Vec<u8>, 0x5ab02c0)"),
    # TwapSpec::sp Compound::serialize_field borrowed — 3 x 322 B
    ("node115-re006-obw4-2e47450", 0x2e47450, 322, "TwapSpec::sp Compound::serialize_field (borrowed &mut Vec<u8>, 0x2e47450)"),
    ("node115-re006-obw4-39199f0", 0x39199f0, 322, "TwapSpec::sp Compound::serialize_field (borrowed &mut Vec<u8>, 0x39199f0)"),
    ("node115-re006-obw4-5aae170", 0x5aae170, 322, "TwapSpec::sp Compound::serialize_field (borrowed &mut Vec<u8>, 0x5aae170)"),
    # TwapSpec::d (duration f64) Compound::serialize_field borrowed — 2 x 126 B
    ("node115-re006-obw4-2e48d40", 0x2e48d40, 126, "TwapSpec::d Compound::serialize_field (borrowed &mut Vec<u8>, 0x2e48d40)"),
    ("node115-re006-obw4-5aafa10", 0x5aafa10, 126, "TwapSpec::d Compound::serialize_field (borrowed &mut Vec<u8>, 0x5aafa10)"),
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
    with tempfile.TemporaryDirectory(prefix="obw4_home_") as thome, tempfile.TemporaryDirectory(prefix="obw4_tgt_") as ttgt:
        env = dict(os.environ)
        env["CARGO_HOME"] = thome
        env["CARGO_TARGET_DIR"] = ttgt
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
        env["RUSTFLAGS"] = "-C save-temps -C codegen-units=16"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
             "--manifest-path", str(PACKET_DIR / "harness" / "Cargo.toml")],
            check=True, env=env, cwd=str(ROOT), capture_output=True, text=True,
        )
        deps = Path(ttgt) / "release" / "deps"
        objs = sorted(deps.glob("orderbook_rmp_wave4-*.orderbook_rmp_wave4.*.rcgu.o"))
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

    body_buf = bytearray()
    body_index = {}
    records = []
    tot_bytes = 0
    tot_raw = 0

    for wid, va, sz, label in TARGETS:
        if fde_map.get(va) != va + sz:
            raise RuntimeError(f"{wid}: FDE mismatch at {hex(va)}")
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
        })

    (PACKET_DIR / "bodies.bin").write_bytes(bytes(body_buf))
    doc = {
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "orderbook",
        "work_item": "RE-006-node115-orderbook-fde-wave4",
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
        wid = rec["id"]
        va, end = rec["start"], rec["end"]
        if va in seen:
            raise RuntimeError(f"Duplicate start VA {hex(va)}")
        seen.add(va)
        if fde_map.get(va) != end:
            raise RuntimeError(f"{hex(va)}: FDE mismatch {fde_map.get(va)} != {end}")
        body = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
        if hashlib.sha256(body).hexdigest() != rec["body_sha256"]:
            raise RuntimeError(f"{wid}: body_sha256 mismatch")
        if rec.get("source_offset") != rec["body_offset"] or rec.get("source_body_sha256") != rec["body_sha256"]:
            raise RuntimeError(f"{wid}: source_offset/source_body_sha256 mismatch")
        tbody = data[toff + (va - tva) : toff + (end - tva)]
        res = byte_progress.compare(body, tbody, rec["relocations"])
        nrd = res["non_relocation_difference_offsets"]
        if nrd:
            raise RuntimeError(f"{wid}: non-relocation diffs: {nrd[:5]}")
        if res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise RuntimeError(f"{wid}: raw_equal_bytes mismatch")
        tot_b += end - va
        tot_raw += res["raw_equal_bytes"]
    if len(seen) != len(TARGETS):
        raise RuntimeError(f"Expected {len(TARGETS)} windows, verified {len(seen)}")
    return tot_b, tot_raw


def run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map):
    rejected = 0
    bad_bodies = bytearray(bodies_bytes)
    rec0 = records_doc["records"][0]
    rel_set = {o for r in rec0["relocations"] for o in range(r["offset"], r["offset"] + r["width"])}
    flip_off = next(i for i in range(rec0["body_length"]) if i not in rel_set)
    bad_bodies[rec0["body_offset"] + flip_off] ^= 0xFF
    bad_doc = json.loads(json.dumps(records_doc, sort_keys=True))
    bad_doc["bodies_sha256"] = hashlib.sha256(bytes(bad_bodies)).hexdigest()
    bsha = hashlib.sha256(bytes(bad_bodies[rec0["body_offset"] : rec0["body_offset"] + rec0["body_length"]])).hexdigest()
    bad_doc["records"][0]["body_sha256"] = bsha
    bad_doc["records"][0]["source_body_sha256"] = bsha
    try:
        verify_records(bad_doc, bytes(bad_bodies), data, secs, fde_map)
        raise AssertionError("Control 1 failed")
    except RuntimeError:
        rejected += 1

    for mutate in (
        lambda d: d["records"][0].__setitem__("end", d["records"][0]["end"] - 1),
        lambda d: d["records"][0].__setitem__("relocations", d["records"][0]["relocations"][1:]),
        lambda d: d.__setitem__("target_sha256", "0" * 64),
        lambda d: (d["records"][0].__setitem__("start", d["records"][1]["start"]), d["records"][1].__setitem__("start", d["records"][0]["start"])),
        lambda d: (d["records"][1].__setitem__("start", d["records"][0]["start"]), d["records"][1].__setitem__("end", d["records"][0]["end"])),
    ):
        bd = json.loads(json.dumps(records_doc, sort_keys=True))
        mutate(bd)
        try:
            verify_records(bd, bodies_bytes, data, secs, fde_map)
            raise AssertionError("Control failed")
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
            wid = rec["id"]
            stored = bodies_bytes[rec["body_offset"] : rec["body_offset"] + rec["body_length"]]
            ok = any(
                body == stored
                and [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rs]
                == rec["relocations"]
                for _, body, rs in cands
            )
            if not ok:
                raise RuntimeError(f"Rebuild did not reproduce {wid}")

    controls = run_negative_controls(records_doc, bodies_bytes, data, secs, fde_map) if args.self_test else 0
    reg_deps = (PACKET_DIR / "harness" / "Cargo.lock").read_text().count("registry+")
    if reg_deps != 0:
        raise RuntimeError(f"RR-03 violation: {reg_deps} registry+ entries")

    nwin = len(records_doc["records"])
    print(
        f"PASS: windows={nwin}/{len(TARGETS)}, "
        f"bytes={tot_b}, raw_equal={tot_raw}, non_reloc_diffs=0, "
        f"registry_deps={reg_deps}, controls={controls}/6 rejected"
    )


if __name__ == "__main__":
    main()
